import type { Session } from './PacketLab'
import { encodeHex, INFO_LABEL, lengthPrefix, transcriptFields, type WireFrame } from './protocol/wire'

const clip = (text: string, max: number) => (text.length > max ? `${text.slice(0, max - 1)}…` : text)
const short = (hex: string) => `${hex.slice(0, 8)}…${hex.slice(-6)}`

export function Figures({ session }: { session: Session | null }) {
  return (
    <section id="derivation" aria-labelledby="derivation-title">
      <h2 id="derivation-title">One secret, two keys, one unambiguous transcript</h2>
      {session && (
        <div className="figures">
          <figure>
            <KeySchedule session={session} />
            <figcaption>
              <strong>Fig. 1</strong> HKDF-Extract (3) mixes the <code>session_id</code> (1) as salt with the 32-byte
              secret (2). Two expansions (4, 5) with different info labels give each direction its own key, so a frame
              signed with <code>K_c2s</code> (6) never verifies under <code>K_s2c</code> (7).
            </figcaption>
          </figure>
          <figure>
            <Transcript session={session} />
            <figcaption>
              <strong>Fig. 2</strong> The transcript of the last frame sealed in the lab. Each field follows its own
              byte length, written as <code>u64::to_be_bytes</code> (brass), so bytes cannot shift from one field to
              the next. The payload is serialized with its object keys sorted at every depth.
            </figcaption>
          </figure>
        </div>
      )}
    </section>
  )
}

function Box({ x, y, w, h, n, lines, accent = false }: {
  x: number
  y: number
  w: number
  h: number
  /** Reference numeral used by the caption. */
  n: number
  lines: [text: string, tone?: string][]
  accent?: boolean
}) {
  return (
    <g>
      <rect x={x} y={y} width={w} height={h} className={accent ? 'box accent' : 'box'} />
      {lines.map(([text, tone], i) => (
        <text key={i} x={x + 9} y={y + 17 + i * 14} className={tone}>{text}</text>
      ))}
      <path d={`M${x + w - 14} ${y + 7}q3 -11 12 -13`} className="leader" />
      <text x={x + w + 1} y={y - 2} className="numeral">{n}</text>
    </g>
  )
}

function KeySchedule({ session }: { session: Session }) {
  const { keys } = session
  const label = (name: string): [string][] => name.split(/(?<=v1\/)/).map((part) => [part])
  return (
    <svg
      viewBox="0 0 340 432"
      role="img"
      aria-label={
        `Key schedule. PRK = HKDF-Extract(salt = session_id, IKM = session secret). ` +
        `K_c2s = HKDF-Expand(PRK, "${INFO_LABEL.client_to_server}", 32). ` +
        `K_s2c = HKDF-Expand(PRK, "${INFO_LABEL.server_to_client}", 32).`
      }
    >
      <path className="line" d="M77 68v22h48v20M253 68v22h-48v20M166 162v28M166 212v18M77 250v-20h176v20M77 318v42M253 318v42" />
      <path className="divider" d="M166 244v174" />
      <Box x={2} y={16} w={150} h={52} n={1} lines={[['session_id'], ['salt', 'muted'], [short(session.sessionId), 'muted']]} />
      <Box x={180} y={16} w={146} h={52} n={2} lines={[['SessionSecret'], ['ikm, 32 bytes', 'muted'], [short(session.secret), 'key']]} />
      <Box x={76} y={110} w={180} h={52} n={3} lines={[['HKDF-Extract'], ['salt = session_id', 'muted'], ['ikm  = SessionSecret', 'muted']]} />
      <text x={166} y={205} textAnchor="middle">PRK</text>
      <Box x={2} y={250} w={150} h={68} n={4} lines={[['HKDF-Expand'], ['L = 32, info =', 'muted'], ...label(INFO_LABEL.client_to_server)]} />
      <Box x={180} y={250} w={146} h={68} n={5} lines={[['HKDF-Expand'], ['L = 32, info =', 'muted'], ...label(INFO_LABEL.server_to_client)]} />
      <Box x={2} y={360} w={150} h={52} n={6} accent lines={[['K_c2s', 'key'], [short(keys.client_to_server), 'key'], ['client_to_server', 'muted']]} />
      <Box x={180} y={360} w={146} h={52} n={7} accent lines={[['K_s2c', 'key'], [short(keys.server_to_client), 'key'], ['server_to_client', 'muted']]} />
    </svg>
  )
}

function Transcript({ session }: { session: Session }) {
  const frame = JSON.parse(session.line) as WireFrame
  const fields = transcriptFields(session.direction, frame)
  const keyName = session.direction === 'client_to_server' ? 'K_c2s' : 'K_s2c'
  return (
    <svg
      viewBox="0 0 340 432"
      role="img"
      aria-label={
        `MAC transcript: ${fields.map(({ name, bytes, text }) => `${name}, ${bytes.length} bytes, ${text}`).join('; ')}. ` +
        `HMAC-SHA256 under ${keyName} gives ${frame.mac}.`
      }
    >
      {fields.map(({ name, text, bytes }, row) => {
        const y = 14 + row * 48
        const isBinary = name === 'v' || name === 'seq'
        return (
          <g key={name}>
            <text x={2} y={y} className="muted">{`${name}, ${bytes.length} ${bytes.length === 1 ? 'byte' : 'bytes'}`}</text>
            {encodeHex(lengthPrefix(bytes)).match(/../g)!.map((byte, i) => (
              <g key={i}>
                <rect x={2 + i * 16} y={y + 6} width={16} height={22} className="box accent" />
                <text x={10 + i * 16} y={y + 21} textAnchor="middle" className="small key">{byte}</text>
              </g>
            ))}
            <rect x={130} y={y + 6} width={208} height={22} className="box" />
            <text x={137} y={y + 21} className="small">{clip(isBinary ? encodeHex(bytes) : text, 34)}</text>
          </g>
        )
      })}
      <path className="line" d="M170 282v24M170 334v22" />
      <rect x={76} y={306} width={188} height={28} className="box" />
      <text x={170} y={324} textAnchor="middle">HMAC-SHA256(<tspan className="key">{keyName}</tspan>)</text>
      <rect x={52} y={356} width={236} height={56} className="box accent" />
      <text x={170} y={372} textAnchor="middle" className="muted">mac</text>
      <text x={170} y={388} textAnchor="middle" className="key">{frame.mac.slice(0, 32)}</text>
      <text x={170} y={403} textAnchor="middle" className="key">{frame.mac.slice(32)}</text>
    </svg>
  )
}
