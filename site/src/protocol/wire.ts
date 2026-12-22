// Browser port of src/crypto.rs, src/policy.rs and src/session.rs on SubtleCrypto.
// Checked byte for byte against the Rust CLI in wire.test.ts.

export type Direction = 'client_to_server' | 'server_to_client'
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json }

export const PROTOCOL_VERSION = 1
export const FIELDS = ['v', 'session_id', 'seq', 'kind', 'payload', 'mac'] as const

export const INFO_LABEL: Record<Direction, string> = {
  client_to_server: 'ipc-wire-guard/v1/client->server',
  server_to_client: 'ipc-wire-guard/v1/server->client',
}

export const opposite = (direction: Direction): Direction =>
  direction === 'client_to_server' ? 'server_to_client' : 'client_to_server'

export interface WireFrame {
  v: number
  session_id: string
  seq: number
  kind: string
  payload: Json
  mac: string
}

export type MessagePolicy = Record<Direction, string[]> & { maxFrameBytes: number }

export interface DirectionalKeys extends Record<Direction, CryptoKey> {
  hex: Record<Direction, string>
}

export class WireError extends Error {
  constructor(
    readonly variant: string,
    message: string,
    /** Payload as Rust's `Debug` prints it. */
    detail = '',
  ) {
    super(message)
    this.debug = `WireError::${variant}${detail}`
  }
  readonly debug: string
}

const encoder = new TextEncoder()
const utf8 = (text: string) => encoder.encode(text)

export const encodeHex = (bytes: Uint8Array) =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')

const decodeHex = (hex: string) => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16))

export const randomHex = (byteLength: number) => encodeHex(crypto.getRandomValues(new Uint8Array(byteLength)))

// Rust sorts keys by UTF-8 bytes, which is code point order; the JS default is UTF-16 unit order.
function compareUtf8(a: string, b: string): number {
  const [x, y] = [utf8(a), utf8(b)]
  const at = x.findIndex((byte, i) => byte !== y[i])
  return at === -1 ? x.length - y.length : x[at]! - (y[at] ?? -1)
}

// shortcut: JSON.parse cannot tell 1.0 from 1, so float payloads with integral values would sign
// differently from Rust; compile src/crypto.rs to WASM if the lab ever accepts typed-in payloads.
export function canonicalJson(value: Json): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (value !== null && typeof value === 'object') {
    const entries = Object.keys(value).sort(compareUtf8)
    return `{${entries.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key]!)}`).join(',')}}`
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || Object.is(value, -0) || (Number.isInteger(value) && !Number.isSafeInteger(value))) {
      throw new RangeError(`${value} has no exact serde_json equivalent`)
    }
  }
  return JSON.stringify(value)
}

export async function deriveKeys(secretHex: string, sessionId: string): Promise<DirectionalKeys> {
  const { subtle } = crypto
  const secret = await subtle.importKey('raw', decodeHex(secretHex), 'HKDF', false, ['deriveBits'])
  const expand = async (direction: Direction) =>
    new Uint8Array(
      await subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: utf8(sessionId), info: utf8(INFO_LABEL[direction]) },
        secret,
        256,
      ),
    )
  const hmacKey = (raw: Uint8Array<ArrayBuffer>) =>
    subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'])

  const [c2s, s2c] = await Promise.all([expand('client_to_server'), expand('server_to_client')])
  return {
    client_to_server: await hmacKey(c2s),
    server_to_client: await hmacKey(s2c),
    hex: { client_to_server: encodeHex(c2s), server_to_client: encodeHex(s2c) },
  }
}

function u64be(value: number): Uint8Array {
  const bytes = new Uint8Array(8)
  new DataView(bytes.buffer).setBigUint64(0, BigInt(value))
  return bytes
}

export const lengthPrefix = (field: Uint8Array) => u64be(field.length)

type Signed = Omit<WireFrame, 'mac'>

/** The six MAC inputs in transcript order, before length prefixes are added. */
export function transcriptFields(direction: Direction, frame: Signed) {
  return [
    { name: 'v', text: String(frame.v), bytes: Uint8Array.of(frame.v) },
    { name: 'info_label', text: INFO_LABEL[direction], bytes: utf8(INFO_LABEL[direction]) },
    { name: 'session_id', text: frame.session_id, bytes: utf8(frame.session_id) },
    { name: 'seq', text: String(frame.seq), bytes: u64be(frame.seq) },
    { name: 'kind', text: frame.kind, bytes: utf8(frame.kind) },
    { name: 'payload', text: canonicalJson(frame.payload), bytes: utf8(canonicalJson(frame.payload)) },
  ]
}

const transcript = (direction: Direction, frame: Signed) =>
  Uint8Array.from(transcriptFields(direction, frame).flatMap(({ bytes }) => [...lengthPrefix(bytes), ...bytes]))

function checkKind(policy: MessagePolicy, direction: Direction, kind: string) {
  if (policy[direction].includes(kind)) return
  throw new WireError(
    'DisallowedKind',
    `message kind \`${kind}\` is not permitted in direction \`${direction}\``,
    ` { kind: ${JSON.stringify(kind)}, direction: "${direction}" }`,
  )
}

/** Signs without a policy check, like `ipc-wire-guard sign`. */
export async function seal(
  keys: DirectionalKeys, sessionId: string, direction: Direction, seq: number, kind: string, payload: Json,
): Promise<string> {
  const frame: Signed = { v: PROTOCOL_VERSION, session_id: sessionId, seq, kind, payload }
  const mac = encodeHex(new Uint8Array(await crypto.subtle.sign('HMAC', keys[direction], transcript(direction, frame))))
  return (
    `{"v":${PROTOCOL_VERSION},"session_id":${JSON.stringify(sessionId)},"seq":${seq},` +
    `"kind":${JSON.stringify(kind)},"payload":${canonicalJson(payload)},"mac":"${mac}"}`
  )
}

const invalidJson = (reason: string) =>
  new WireError('InvalidJson', `malformed frame JSON: ${reason}`, `(${JSON.stringify(reason)})`)

// shortcut: only the unknown-field message matches serde_json verbatim; other InvalidJson reasons
// are worded here. Duplicate top-level keys are not detected because JSON.parse keeps the last one.
function parseFrame(line: string): WireFrame {
  let frame: Partial<WireFrame> | null
  try {
    frame = JSON.parse(line)
  } catch (error) {
    throw invalidJson((error as Error).message)
  }
  if (frame === null || typeof frame !== 'object' || Array.isArray(frame)) throw invalidJson('expected struct WireFrame')

  const unknown = Object.keys(frame).find((key) => !(FIELDS as readonly string[]).includes(key))
  if (unknown !== undefined) {
    const key = JSON.stringify(unknown)
    const column = utf8(line.slice(0, line.indexOf(`${key}:`) + key.length)).length
    const expected = FIELDS.map((field) => `\`${field}\``).join(', ')
    throw invalidJson(`unknown field \`${unknown}\`, expected one of ${expected} at line 1 column ${column}`)
  }
  const missing = FIELDS.find((field) => !(field in frame))
  if (missing) throw invalidJson(`missing field \`${missing}\``)

  const { v, session_id, seq, kind, mac } = frame
  if (!Number.isInteger(v) || v! < 0 || v! > 255) throw invalidJson('invalid value for `v`, expected u8')
  if (!Number.isSafeInteger(seq) || seq! < 0) throw invalidJson('invalid value for `seq`, expected u64')
  if ([session_id, kind, mac].some((field) => typeof field !== 'string')) throw invalidJson('expected a string')
  return frame as WireFrame
}

/** Checks in the order `verify_with_keys` runs them, with the error each one can return. */
export const GATES = [
  { label: 'line', error: 'EmbeddedNewline' },
  { label: 'size', error: 'FrameTooLarge' },
  { label: 'json', error: 'InvalidJson' },
  { label: 'version', error: 'UnsupportedVersion' },
  { label: 'session', error: 'SessionMismatch' },
  { label: 'kind', error: 'DisallowedKind' },
  { label: 'seq', error: 'SequenceMismatch' },
  { label: 'mac', error: 'MacMismatch' },
] as const

export async function verify(
  keys: DirectionalKeys, sessionId: string, direction: Direction, expected: number, policy: MessagePolicy, rawLine: string,
): Promise<WireFrame> {
  const line = rawLine.replace(/\r?\n$/, '')
  if (/[\r\n]/.test(line)) throw new WireError('EmbeddedNewline', 'NDJSON frame contains embedded newline')

  const [actual, max] = [utf8(line).length, policy.maxFrameBytes]
  if (actual > max) {
    throw new WireError(
      'FrameTooLarge', `frame size ${actual} bytes exceeds maximum ${max} bytes`, ` { actual: ${actual}, max: ${max} }`,
    )
  }

  const frame = parseFrame(line)
  if (frame.v !== PROTOCOL_VERSION) {
    throw new WireError('UnsupportedVersion', `unsupported protocol version ${frame.v} (expected 1)`, `(${frame.v})`)
  }
  if (frame.session_id !== sessionId) throw new WireError('SessionMismatch', 'session_id mismatch')
  checkKind(policy, direction, frame.kind)
  if (frame.seq !== expected) {
    throw new WireError(
      'SequenceMismatch',
      `sequence mismatch: expected ${expected}, got ${frame.seq}`,
      ` { expected: ${expected}, got: ${frame.seq} }`,
    )
  }

  const authentic =
    /^[0-9a-f]{64}$/i.test(frame.mac) &&
    (await crypto.subtle.verify('HMAC', keys[direction], decodeHex(frame.mac), transcript(direction, frame)))
  if (!authentic) {
    throw new WireError('MacMismatch', 'HMAC authentication failed (tampered, wrong key, or reflected frame)')
  }
  return frame
}

/** Stateful peer; mirrors `ChannelEndpoint`. */
export class Endpoint {
  nextSendSeq = 1
  expectedRecvSeq = 1

  constructor(
    readonly sendDirection: Direction,
    readonly sessionId: string,
    private readonly keys: DirectionalKeys,
    private readonly policy: MessagePolicy,
  ) {}

  async seal(kind: string, payload: Json): Promise<string> {
    checkKind(this.policy, this.sendDirection, kind)
    const line = await seal(this.keys, this.sessionId, this.sendDirection, this.nextSendSeq, kind, payload)
    this.nextSendSeq += 1
    return line
  }

  async verify(line: string): Promise<WireFrame> {
    const direction = opposite(this.sendDirection)
    const frame = await verify(this.keys, this.sessionId, direction, this.expectedRecvSeq, this.policy, line)
    this.expectedRecvSeq += 1
    return frame
  }
}
