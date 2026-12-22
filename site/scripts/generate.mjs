// Snapshots the Rust crate into src/generated so the site cannot drift from it.
// Run with `npm run generate`; the Pages workflow fails if the output differs.
import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../../', import.meta.url))
const read = (path) => readFileSync(root + path, 'utf8').replaceAll('\r\n', '\n')

function cli(...args) {
  const run = spawnSync('cargo', ['run', '--quiet', '--locked', '--', ...args], {
    cwd: root,
    encoding: 'utf8',
  })
  // Exit 1 is a normal "frame rejected" verdict; anything else is a broken run.
  if (run.error || (run.status !== 0 && !(args[0] === 'verify' && run.status === 1))) {
    throw new Error(`cli ${args[0]} failed (${run.status}): ${run.error ?? run.stderr}`)
  }
  return run.stdout.replaceAll('\r\n', '\n').trimEnd()
}

function must(value, what) {
  if (!value || value.length === 0) throw new Error(`could not extract ${what}`)
  return value
}

/** Rows of the first markdown table after `heading`, header row dropped. */
function table(markdown, heading) {
  const lines = markdown.slice(must(markdown.indexOf(heading) + 1, heading)).split('\n')
  const start = lines.findIndex((line) => line.startsWith('|'))
  const end = lines.findIndex((line, i) => i > start && !line.startsWith('|'))
  const rows = lines.slice(start + 2, end === -1 ? undefined : end)
  return must(rows, heading).map((row) => row.split('|').slice(1, -1).map((cell) => cell.trim()))
}

const readme = read('README.md')
const lib = read('src/lib.rs')

const spec = {
  version: cli('--version').split(' ')[1],
  schema: cli('schema'),
  usage: cli('--help'),
  fields: table(readme, '## Wire Format Specification').map(([name, type, constraints]) => ({
    name: name.replaceAll('`', ''),
    type: type.replaceAll('`', ''),
    constraints,
  })),
  errors: must([...lib.matchAll(/#\[error\("(.+)"\)\]\s+(\w+)/g)], 'WireError').map((m) => ({
    variant: m[2],
    message: m[1],
  })),
  scope: must(readme.match(/> \*\*Scope note:\*\* (.+)/)?.[1], 'scope note'),
  stride: table(read('SECURITY.md'), '## Threat Model').map(
    ([threat, vector, control, caller]) => ({ threat, vector, control, caller }),
  ),
}

const C2S = 'client_to_server'
const S2C = 'server_to_client'
const secret = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
const session = '9f8c2a1b4d6e7f0123456789abcdef01'

const sign = (v) => ({
  ...v,
  line: cli(
    'sign', '--secret', v.secret, '--session', v.session, '--direction', v.direction,
    '--seq', String(v.seq), '--kind', v.kind, '--payload', v.payload,
  ),
})

const base = { secret, session, direction: C2S, seq: 1, kind: 'ping', payload: '{"b":2,"a":1}' }
const signed = [
  { ...base, name: 'README payload, client to server' },
  { ...base, name: 'same input, server to client', direction: S2C },
  { ...base, name: 'different session salt', session: 'session-alpha-01' },
  { ...base, name: 'different secret', secret: '11'.repeat(32) },
  { ...base, name: 'sequence above 32 bits', seq: 4294967299 },
  { ...base, name: 'nested objects inside arrays', payload: '{"z":1,"a":[{"d":4,"c":3},{"y":"hi","x":true}]}' },
  { ...base, name: 'integer-like keys sort as strings', payload: '{"b":0,"10":1,"9":2,"a":3}' },
  { ...base, name: 'keys sort by code point, not UTF-16 unit', payload: '{"\u{1f600}":1,"\uff5e":2,"é":3}' },
  { ...base, name: 'string escapes', payload: JSON.stringify({ s: '\u0000\b\t\n\f\r\u001f"\\/\u007f\u2028é\u{1f600}' }) },
  { ...base, name: 'scalars', payload: '[null,true,false,-7,0.5,"",{},[]]' },
  { ...base, name: 'bare string payload', payload: '"hello"' },
  { ...base, name: 'non-ASCII kind', kind: 'présence' },
].map(sign)

const good = signed[0].line
const frame = JSON.parse(good)
const edit = (change) => JSON.stringify({ ...frame, ...change })
const at = (seq) => sign({ ...base, seq }).line
const flipped = (frame.mac[0] === '0' ? '1' : '0') + frame.mac.slice(1)

const verified = [
  { name: 'valid', line: good },
  { name: 'valid with trailing LF', line: `${good}\n` },
  { name: 'valid with trailing CRLF', line: `${good}\r\n` },
  { name: 'uppercase MAC hex', line: edit({ mac: frame.mac.toUpperCase() }) },
  { name: 'reordered payload keys', line: edit({ payload: { b: 2, a: 1 } }) },
  { name: 'replay', line: good, expected: 2 },
  { name: 'gap', line: at(3) },
  { name: 'reflection', line: good, direction: S2C },
  { name: 'flipped MAC nibble', line: edit({ mac: flipped }) },
  { name: 'short MAC', line: edit({ mac: 'abcd' }) },
  { name: 'tampered payload', line: edit({ payload: { a: 1, b: 3 } }) },
  { name: 'unknown field last', line: edit({ extra: 1 }) },
  { name: 'unknown field first', line: JSON.stringify({ extra: 1, ...frame }) },
  { name: 'disallowed kind', line: good, allow: 'heartbeat' },
  { name: 'foreign session', line: good, session: 'session-beta-02' },
  { name: 'forged session', line: edit({ session_id: 'session-beta-02' }), session: 'session-beta-02' },
  { name: 'unsupported version', line: edit({ v: 2 }) },
  { name: 'embedded newline', line: `${good}\n${good}` },
  { name: 'oversized before parse', line: `{not-json:${'x'.repeat(300)}`, max: 256 },
  { name: 'disallowed kind outranks wrong sequence', line: at(3), allow: 'heartbeat' },
  { name: 'wrong sequence outranks bad MAC', line: edit({ mac: flipped }), expected: 2 },
].map(({ direction = C2S, expected = 1, allow = 'ping', max = 65536, session: s = session, ...v }) => {
  const out = JSON.parse(cli(
    'verify', '--secret', secret, '--session', s, '--direction', direction,
    '--expected-seq', String(expected), '--allow-kind', allow, '--max-bytes', String(max),
    '--line', v.line,
  ))
  return { ...v, secret, session: s, direction, expected, allow, max, error: out.error ?? null }
})

const write = (name, data) =>
  writeFileSync(new URL(`../src/generated/${name}`, import.meta.url), `${JSON.stringify(data, null, 2)}\n`)
write('spec.json', spec)
write('vectors.json', { signed, verified })
console.log(`${signed.length} signed and ${verified.length} verified vectors, ${spec.errors.length} WireError variants`)
