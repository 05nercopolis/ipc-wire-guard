import { describe, expect, test } from 'vitest'
import spec from '../generated/spec.json'
import vectors from '../generated/vectors.json'
import {
  canonicalJson, deriveKeys, Endpoint, INFO_LABEL, seal, verify, WireError,
  type Direction, type MessagePolicy,
} from './wire'

const errorOf = (promise: Promise<unknown>): Promise<WireError | null> =>
  promise.then(() => null, (error) => error as WireError)

describe('byte-for-byte parity with `cargo run -- sign`', () => {
  test.each(vectors.signed)('$name', async (v) => {
    const keys = await deriveKeys(v.secret, v.session)
    const line = await seal(keys, v.session, v.direction as Direction, v.seq, v.kind, JSON.parse(v.payload))
    expect(JSON.parse(line).mac).toBe(JSON.parse(v.line).mac)
    expect(line).toBe(v.line)
  })
})

describe('verdict parity with `cargo run -- verify`', () => {
  test.each(vectors.verified)('$name', async (v) => {
    const keys = await deriveKeys(v.secret, v.session)
    const policy: MessagePolicy = {
      maxFrameBytes: v.max,
      client_to_server: [v.allow],
      server_to_client: [v.allow],
    }
    const error = await errorOf(verify(keys, v.session, v.direction as Direction, v.expected, policy, v.line))
    expect(error?.message ?? null).toBe(v.error)
    if (error) expect(spec.errors.map((e) => e.variant)).toContain(error.variant)
  })
})

test('HKDF info labels match src/crypto.rs', async () => {
  const { readFileSync } = await import('node:fs')
  const crypto = readFileSync('../src/crypto.rs', 'utf8')
  for (const label of Object.values(INFO_LABEL)) expect(crypto).toContain(`b"${label}"`)
})

describe('malformed frames are InvalidJson', () => {
  const mac = 'a'.repeat(64)
  const ok = { v: 1, session_id: 's', seq: 1, kind: 'k', payload: {}, mac }
  test.each([
    ['not JSON', '{nope'],
    ['not an object', '[]'],
    ['null', 'null'],
    ['missing field', JSON.stringify({ ...ok, payload: undefined })],
    ['v out of u8 range', JSON.stringify({ ...ok, v: 256 })],
    ['negative seq', JSON.stringify({ ...ok, seq: -1 })],
    ['string seq', JSON.stringify({ ...ok, seq: '1' })],
    ['numeric kind', JSON.stringify({ ...ok, kind: 1 })],
  ])('%s', async (_name, line) => {
    const keys = await deriveKeys('00'.repeat(32), 's')
    const policy = { maxFrameBytes: 65536, client_to_server: ['k'], server_to_client: ['k'] }
    expect((await errorOf(verify(keys, 's', 'client_to_server', 1, policy, line)))?.variant).toBe('InvalidJson')
  })
})

test('numbers JavaScript cannot represent the way serde_json does are refused, not mis-signed', () => {
  expect(() => canonicalJson(2 ** 53)).toThrow(RangeError)
  expect(() => canonicalJson(-0)).toThrow(RangeError)
  expect(() => canonicalJson(Number.NaN)).toThrow(RangeError)
})

test('an endpoint advances counters only on success', async () => {
  const keys = await deriveKeys('22'.repeat(32), 's')
  const policy: MessagePolicy = { maxFrameBytes: 65536, client_to_server: ['ping'], server_to_client: ['pong'] }
  const client = new Endpoint('client_to_server', 's', keys, policy)
  const server = new Endpoint('server_to_client', 's', keys, policy)

  expect((await errorOf(client.seal('pong', {})))?.variant).toBe('DisallowedKind')
  expect(client.nextSendSeq).toBe(1)

  const one = await client.seal('ping', { n: 1 })
  const two = await client.seal('ping', { n: 2 })
  expect(client.nextSendSeq).toBe(3)

  expect((await errorOf(server.verify(two)))?.debug).toBe('WireError::SequenceMismatch { expected: 1, got: 2 }')
  expect(server.expectedRecvSeq).toBe(1)
  await server.verify(one)
  expect((await errorOf(server.verify(one)))?.debug).toBe('WireError::SequenceMismatch { expected: 2, got: 1 }')
  await server.verify(two)
  expect(server.expectedRecvSeq).toBe(3)
})
