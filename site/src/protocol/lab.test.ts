import { beforeEach, describe, expect, test } from 'vitest'
import { frameParts, Lab, type Attempt } from './lab'
import type { Direction } from './wire'

const directions: Direction[] = ['client_to_server', 'server_to_client']

describe.each(directions)('packet lab, %s', (direction) => {
  let lab: Lab
  const outcome = async (attempt: Attempt) => (await lab.run(attempt, direction)).map((r) => r.error?.variant ?? 'accepted')
  const receiver = () => (direction === 'client_to_server' ? lab.server : lab.client)
  const sender = () => (direction === 'client_to_server' ? lab.client : lab.server)

  beforeEach(async () => {
    lab = await Lab.create()
  })

  test('valid frames are accepted and advance the receiver', async () => {
    expect(await outcome('valid')).toEqual(['accepted'])
    expect(await outcome('valid')).toEqual(['accepted'])
    expect(receiver().expectedRecvSeq).toBe(3)
    expect(sender().nextSendSeq).toBe(3)
  })

  test('reordered payload keys are accepted, and the bytes really differ', async () => {
    const genuine = await lab.hold(direction)
    const [result] = await lab.run('reorder', direction)
    expect(result!.error).toBeNull()
    expect(result!.line).not.toBe(genuine)
    expect(JSON.parse(result!.line)).toEqual(JSON.parse(genuine))
    expect(receiver().expectedRecvSeq).toBe(2)
  })

  const attacks: [Attempt, string[]][] = [
    ['replay', ['SequenceMismatch']],
    ['gap', ['SequenceMismatch']],
    ['reflect', ['MacMismatch']],
    ['flip-mac', ['MacMismatch']],
    ['smuggle', ['InvalidJson']],
    ['disallowed', ['DisallowedKind']],
    ['transplant', ['SessionMismatch', 'MacMismatch']],
  ]

  // Reflection only reaches the MAC check when seq and kind line up, so try uneven counters too.
  test.each(attacks)('%s is rejected as %j without moving any receive counter', async (attack, expected) => {
    for (let round = 0; round < 3; round++) {
      await lab.run('valid', direction)
      const before = [lab.client.expectedRecvSeq, lab.server.expectedRecvSeq]
      expect(await outcome(attack)).toEqual(expected)
      expect([lab.client.expectedRecvSeq, lab.server.expectedRecvSeq]).toEqual(before)
    }
    expect(await outcome('valid')).toEqual(['accepted'])
  })

  test('the genuine held frame is still accepted after every attack in a row', async () => {
    await lab.run('valid', direction)
    const genuine = await lab.hold(direction)
    for (const [attack] of attacks) await lab.run(attack, direction)
    const [result] = await lab.run('valid', direction)
    expect(result!.line).toBe(genuine)
    expect(result!.error).toBeNull()
  })

  test('replay with no history delivers a valid frame first', async () => {
    expect(await outcome('replay')).toEqual(['accepted', 'SequenceMismatch'])
  })

  test('displayed parts always reassemble to the exact wire bytes', async () => {
    for (const attempt of ['valid', 'reorder', ...attacks.map(([a]) => a)] as Attempt[]) {
      for (const { line } of await lab.run(attempt, direction)) {
        expect(`{${frameParts(line).map(({ name, json }) => `"${name}":${json}`).join(',')}}`).toBe(line)
      }
    }
  })
})

test('each session gets fresh random secrets and ids', async () => {
  const [a, b] = await Promise.all([Lab.create(), Lab.create()])
  expect(a.secret).toMatch(/^[0-9a-f]{64}$/)
  expect(a.sessionId).toMatch(/^[0-9a-f]{32}$/)
  expect(a.secret).not.toBe(b.secret)
  expect(a.sessionId).not.toBe(b.sessionId)
  expect(a.keys.hex.client_to_server).not.toBe(a.keys.hex.server_to_client)
})
