import {
  deriveKeys, Endpoint, randomHex, seal, WireError,
  type Direction, type DirectionalKeys, type Json, type MessagePolicy, type WireFrame,
} from './wire'

export type Attempt =
  | 'valid' | 'reorder' | 'replay' | 'gap' | 'reflect' | 'flip-mac' | 'smuggle' | 'disallowed' | 'transplant'

export interface Delivery {
  attempt: Attempt
  note: string
  /** Direction the frame was sealed for. */
  direction: Direction
  to: 'client' | 'server'
  line: string
  /** Top-level fields to underline on the wire: what was changed, or what gives the frame away. */
  touched: string[]
  error: WireError | null
  expectedBefore: number
  expectedAfter: number
}

// `heartbeat` is allowed both ways so a reflected frame clears the policy check and meets the MAC check.
export const POLICY: MessagePolicy = {
  maxFrameBytes: 65_536,
  client_to_server: ['request', 'heartbeat'],
  server_to_client: ['response', 'event', 'heartbeat'],
}

const MESSAGES: Record<Direction, [string, Json][]> = {
  client_to_server: [
    ['request', { action: 'restart', target: { force: false, unit: 'indexer' } }],
    ['request', { action: 'status', verbose: true }],
    ['heartbeat', { load: 12, uptime: 4810 }],
  ],
  server_to_client: [
    ['response', { ok: true, result: { pid: 4312, unit: 'indexer' } }],
    ['event', { level: 'info', name: 'index_complete' }],
    ['heartbeat', { load: 31, uptime: 9204 }],
  ],
}

const DISALLOWED: Record<Direction, string> = { client_to_server: 'event', server_to_client: 'request' }

const edit = (line: string, change: Record<string, Json>) => JSON.stringify({ ...JSON.parse(line), ...change })

function reverseKeys(value: Json): Json {
  if (Array.isArray(value)) return value.map(reverseKeys)
  if (value === null || typeof value !== 'object') return value
  return Object.fromEntries(Object.entries(value).reverse().map(([key, inner]) => [key, reverseKeys(inner)]))
}

/** Splits a compact frame into its top-level members without changing any bytes. */
export const frameParts = (line: string) =>
  Object.entries(JSON.parse(line) as Record<string, Json>).map(([name, value]) => ({
    name,
    json: JSON.stringify(value),
  }))

export class Lab {
  readonly client: Endpoint
  readonly server: Endpoint
  /** Sealed by the real sender, intercepted, not delivered yet. */
  private held: Partial<Record<Direction, string>> = {}
  private lastAccepted: Partial<Record<Direction, string>> = {}
  private lastSealed: Partial<Record<Direction, string>> = {}

  private constructor(readonly secret: string, readonly sessionId: string, readonly keys: DirectionalKeys) {
    this.client = new Endpoint('client_to_server', sessionId, keys, POLICY)
    this.server = new Endpoint('server_to_client', sessionId, keys, POLICY)
  }

  static async create(): Promise<Lab> {
    const [secret, sessionId] = [randomHex(32), randomHex(16)]
    return new Lab(secret, sessionId, await deriveKeys(secret, sessionId))
  }

  private peers(direction: Direction) {
    return direction === 'client_to_server'
      ? { sender: this.client, receiver: this.server }
      : { sender: this.server, receiver: this.client }
  }

  /** The genuine frame currently on the wire, sealing a new one if there is none. */
  async hold(direction: Direction): Promise<string> {
    const { sender } = this.peers(direction)
    const messages = MESSAGES[direction]
    const [kind, payload] = messages[(sender.nextSendSeq - 1) % messages.length]!
    return (this.held[direction] ??= this.lastSealed[direction] = await sender.seal(kind, payload))
  }

  heldSeq(direction: Direction): number | null {
    const line = this.held[direction]
    return line ? (JSON.parse(line) as WireFrame).seq : null
  }

  /** The last frame the real sender sealed, exactly as `ipc-wire-guard sign` prints it. */
  genuine(direction: Direction): string | undefined {
    return this.lastSealed[direction]
  }

  async run(attempt: Attempt, direction: Direction): Promise<Delivery[]> {
    const { sender, receiver } = this.peers(direction)

    const deliver = async (line: string, note: string, touched: string[] = [], target = receiver): Promise<Delivery> => {
      const expectedBefore = target.expectedRecvSeq
      const error = await target.verify(line).then(
        () => null,
        (reason: unknown) => {
          if (reason instanceof WireError) return reason
          throw reason
        },
      )
      if (!error) {
        this.lastAccepted[direction] = line
        this.held[direction] = undefined
      }
      return {
        attempt, note, direction, line, touched, error, expectedBefore,
        to: target === this.client ? 'client' : 'server',
        expectedAfter: target.expectedRecvSeq,
      }
    }
    // A peer that holds the real key but ignores counters and policy: the strongest attacker for each check.
    const forge = (seq: number, kind: string, payload: Json) =>
      seal(this.keys, this.sessionId, direction, seq, kind, payload)

    switch (attempt) {
      case 'valid':
        return [await deliver(await this.hold(direction), 'Genuine frame, delivered untouched')]

      case 'reorder': {
        const line = await this.hold(direction)
        const payload = reverseKeys(JSON.parse(line).payload)
        return [await deliver(edit(line, { payload }), 'Payload keys reversed at every depth', ['payload'])]
      }

      case 'replay': {
        const first = this.lastAccepted[direction] ? [] : await this.run('valid', direction)
        return [...first, await deliver(this.lastAccepted[direction]!, 'Byte-identical copy of the last accepted frame', ['seq'])]
      }

      case 'gap': {
        const [kind, payload] = MESSAGES[direction][0]!
        const line = await forge(receiver.expectedRecvSeq + 2, kind, payload)
        return [await deliver(line, 'Correctly signed, but two frames ahead', ['seq'])]
      }

      case 'reflect': {
        const line = await forge(sender.expectedRecvSeq, 'heartbeat', { load: 12, uptime: 4810 })
        return [await deliver(line, "Sender's own frame returned, with seq and kind the sender would accept", ['mac'], sender)]
      }

      case 'flip-mac': {
        const line = await this.hold(direction)
        const { mac } = JSON.parse(line) as WireFrame
        const flipped = (mac[0] === '0' ? '1' : '0') + mac.slice(1)
        return [await deliver(edit(line, { mac: flipped }), 'First hex character of the tag changed', ['mac'])]
      }

      case 'smuggle':
        return [await deliver(edit(await this.hold(direction), { extra: 1 }), 'Unknown top-level field added', ['extra'])]

      case 'disallowed': {
        const line = await forge(receiver.expectedRecvSeq, DISALLOWED[direction], { action: 'escalate' })
        return [await deliver(line, 'Correctly signed, but the kind is not on the allowlist', ['kind'])]
      }

      case 'transplant': {
        const foreignId = randomHex(16)
        const foreignKeys = await deriveKeys(this.secret, foreignId)
        const [kind, payload] = MESSAGES[direction][0]!
        const line = await seal(foreignKeys, foreignId, direction, receiver.expectedRecvSeq, kind, payload)
        return [
          await deliver(line, 'Frame recorded in another session', ['session_id']),
          await deliver(edit(line, { session_id: this.sessionId }), 'Same frame, session_id rewritten to match', ['session_id']),
        ]
      }
    }
  }
}
