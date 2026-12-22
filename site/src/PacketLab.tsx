import { useCallback, useEffect, useRef, useState } from 'react'
import { frameParts, Lab, POLICY, type Attempt, type Delivery } from './protocol/lab'
import { GATES, opposite, type Direction, type Endpoint } from './protocol/wire'

/** What the figures and CLI recipes need to show the same live values as the lab. */
export interface Session {
  secret: string
  sessionId: string
  keys: Record<Direction, string>
  direction: Direction
  /** Last frame sealed by the real sender. */
  line: string
}

interface LogEntry extends Delivery {
  id: number
  sessionId: string
}

export const ATTEMPTS: { id: Attempt; label: string; expect: string }[] = [
  { id: 'valid', label: 'Send valid frame', expect: 'Accepted' },
  { id: 'replay', label: 'Replay previous frame', expect: 'SequenceMismatch' },
  { id: 'gap', label: 'Skip sequence (+2 gap)', expect: 'SequenceMismatch' },
  { id: 'reflect', label: 'Reflect back to sender', expect: 'MacMismatch' },
  { id: 'flip-mac', label: 'Flip 1 hex char in MAC', expect: 'MacMismatch' },
  { id: 'smuggle', label: 'Smuggle unknown key', expect: 'InvalidJson' },
  { id: 'disallowed', label: 'Send disallowed kind', expect: 'DisallowedKind' },
  { id: 'transplant', label: 'Transplant session ID', expect: 'Session, then MAC' },
  { id: 'reorder', label: 'Reorder payload keys', expect: 'Accepted' },
]
const LABELS = Object.fromEntries(ATTEMPTS.map(({ id, label }) => [id, label])) as Record<Attempt, string>

const PEER = { client: 'ClientEndpoint', server: 'ServerEndpoint' } as const
const KEY_NAME: Record<Direction, string> = { client_to_server: 'K_c2s', server_to_client: 'K_s2c' }

const sessionOf = (lab: Lab, direction: Direction): Session => ({
  secret: lab.secret, sessionId: lab.sessionId, keys: lab.keys.hex, direction, line: lab.genuine(direction)!,
})

interface Bench {
  lab: Lab
  direction: Direction
}

export function PacketLab({ onSession }: { onSession: (session: Session) => void }) {
  const [bench, setBench] = useState<Bench | null>(null)
  const [log, setLog] = useState<LogEntry[]>([])
  /** Log entry on the wire; null shows the held frame. */
  const [shownId, setShownId] = useState<number | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const latest = useRef<Bench | null>(null)
  const queue = useRef(Promise.resolve())
  const nextId = useRef(1)

  // Counters live in the Lab, so clicks run one at a time, and each task reads `latest`
  // when it runs: an earlier queued click may have rotated the session or turned the wire around.
  const enqueue = useCallback((task: () => Promise<void>) => {
    queue.current = queue.current.then(task).catch((error: unknown) => setFailure(String(error)))
  }, [])

  const present = useCallback(async (lab: Lab, direction: Direction) => {
    await lab.hold(direction)
    latest.current = { lab, direction }
    setBench(latest.current)
    setShownId(null)
    onSession(sessionOf(lab, direction))
  }, [onSession])

  const rotate = useCallback(() => enqueue(async () => {
    await present(await Lab.create(), latest.current?.direction ?? 'client_to_server')
  }), [enqueue, present])

  useEffect(rotate, [rotate])

  if (failure) {
    return (
      <section id="lab" className="lab-message" role="alert">
        <h2>The packet lab stopped</h2>
        <p>It needs Web Crypto, which browsers only provide over HTTPS or on localhost. Reload to try again.</p>
        <p><code>{failure}</code></p>
      </section>
    )
  }
  if (!bench) return <section id="lab" className="lab-message" aria-busy="true"><p>Deriving session keys</p></section>

  const { lab, direction } = bench
  const change = (next: Direction) => enqueue(() => present(latest.current!.lab, next))

  const run = (attempt: Attempt) => enqueue(async () => {
    const { lab, direction } = latest.current!
    const entries = (await lab.run(attempt, direction)).map((delivery) => ({
      ...delivery, id: nextId.current++, sessionId: lab.sessionId,
    }))
    setLog((previous) => [...previous, ...entries])
    setShownId(entries.at(-1)!.id)
    onSession(sessionOf(lab, direction))
  })

  const shown = log.find(({ id }) => id === shownId) ?? null

  return (
    <section id="lab" aria-labelledby="lab-title">
      <h2 id="lab-title" className="sr-only">Packet lab</h2>

      <div className="session-bar">
        <HexValue name="SessionSecret" value={lab.secret} secret />
        <HexValue name="session_id" value={lab.sessionId} />
        <HexValue name="K_c2s" value={lab.keys.hex.client_to_server} secret />
        <HexValue name="K_s2c" value={lab.keys.hex.server_to_client} secret />
        <button type="button" className="button" onClick={rotate}>Rotate session</button>
      </div>

      <div className="bench">
        <EndpointCard peer="client" endpoint={lab.client} sending={direction === 'client_to_server'} />
        <div className="interceptor">
          <fieldset className="direction">
            <legend className="sr-only">Traffic direction</legend>
            {(['client_to_server', 'server_to_client'] as const).map((value) => (
              <label key={value}>
                <input type="radio" name="direction" checked={direction === value} onChange={() => change(value)} />
                <span>{value}</span>
              </label>
            ))}
          </fieldset>
          <Wire shown={shown} direction={shown?.direction ?? direction} />
          <Frame line={shown?.line ?? lab.genuine(direction)!} touched={shown?.touched ?? []} ok={!shown?.error} />
          <Gates shown={shown} />
          <Verdict shown={shown} heldSeq={lab.heldSeq(direction)} />
          <div className="attempts">
            {ATTEMPTS.map(({ id, label, expect }) => (
              <button
                key={id}
                type="button"
                className={`attempt ${expect === 'Accepted' ? 'passes' : 'fails'} ${id === 'valid' ? 'primary' : ''}`}
                onClick={() => run(id)}
              >
                <span>{label}</span>
                <small><span className="sr-only">Expected: </span>{expect}</small>
              </button>
            ))}
          </div>
        </div>
        <EndpointCard peer="server" endpoint={lab.server} sending={direction === 'server_to_client'} />
      </div>

      <AuditLog log={log} shownId={shownId} onShow={setShownId} />
    </section>
  )
}

function HexValue({ name, value, secret = false }: { name: string; value: string; secret?: boolean }) {
  const [open, setOpen] = useState(false)
  return (
    <div className={`hex-value ${secret ? 'key' : ''}`}>
      <span id={`hex-${name}`}>{name}</span>
      <button
        type="button"
        id={`hex-${name}-value`}
        aria-labelledby={`hex-${name} hex-${name}-value`}
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        {open ? value : `${value.slice(0, 8)}…${value.slice(-8)}`}
      </button>
    </div>
  )
}

function EndpointCard({ peer, endpoint, sending }: {
  peer: 'client' | 'server'
  endpoint: Endpoint
  sending: boolean
}) {
  return (
    <article className={`endpoint ${peer}`}>
      <header>
        <h3>{PEER[peer]}</h3>
        <p>{sending ? 'Sending' : 'Receiving'}</p>
      </header>
      <dl className="counters">
        <div><dt>next_send_seq</dt><dd>{endpoint.nextSendSeq}</dd></div>
        <div><dt>expected_recv_seq</dt><dd>{endpoint.expectedRecvSeq}</dd></div>
      </dl>
      <Policy title="May send" action="Signs with" direction={endpoint.sendDirection} />
      <Policy title="Will accept" action="Verifies with" direction={opposite(endpoint.sendDirection)} />
    </article>
  )
}

function Policy({ title, action, direction }: { title: string; action: string; direction: Direction }) {
  return (
    <div className="policy">
      <h4>{title}</h4>
      <ul>{POLICY[direction].map((kind) => <li key={kind}>{kind}</li>)}</ul>
      <p>{action} <code className="key-name">{KEY_NAME[direction]}</code></p>
    </div>
  )
}

function Wire({ shown, direction }: { shown: LogEntry | null; direction: Direction }) {
  const path = !shown ? 'held' : shown.attempt === 'reflect' ? 'reflected' : 'delivered'
  const verdict = !shown ? '' : shown.error ? 'rejected' : 'accepted'
  return (
    <div className={`wire ${direction} ${path} ${verdict}`} aria-hidden="true">
      <div className="carrier" key={shown?.id ?? 'held'}>
        <svg className="packet" viewBox="0 0 28 18"><path d="M1 1h26v16H1zl13 9L27 1" /></svg>
      </div>
    </div>
  )
}

function Frame({ line, touched, ok }: { line: string; touched: string[]; ok: boolean }) {
  return (
    <pre className="frame" tabIndex={0} role="region" aria-label="NDJSON frame on the wire">
      {'{'}
      {frameParts(line).map(({ name, json }, i) => (
        <span key={name}>
          {i > 0 && ','}
          <span className={touched.includes(name) ? `touched ${ok ? 'accepted' : 'rejected'}` : undefined}>
            <span className="field-name">{`"${name}"`}</span>:<span className={`field-${name}`}>{json}</span>
          </span>
        </span>
      ))}
      {'}'}
    </pre>
  )
}

const GATE_MARK = { passed: 'M2 6.5 5 9.5 10 3', failed: 'M2.5 2.5l7 7M9.5 2.5l-7 7', waiting: 'M3 6h6' }

function Gates({ shown }: { shown: LogEntry | null }) {
  const failedAt = shown?.error ? GATES.findIndex(({ error }) => error === shown.error!.variant) : GATES.length
  return (
    <ol className="gates" aria-label="Checks, in the order the receiver runs them">
      {GATES.map(({ label }, i) => {
        const state = !shown || i > failedAt ? 'waiting' : i === failedAt ? 'failed' : 'passed'
        return (
          <li key={label} className={state}>
            <svg viewBox="0 0 12 12" aria-hidden="true"><path d={GATE_MARK[state]} /></svg>
            {label}
            <span className="sr-only"> {state === 'waiting' ? 'not run' : state}</span>
          </li>
        )
      })}
    </ol>
  )
}

function Verdict({ shown, heldSeq }: { shown: LogEntry | null; heldSeq: number | null }) {
  if (!shown) {
    return (
      <div className="verdict" role="status">
        <p><strong>Held</strong></p>
        <p>Genuine frame {heldSeq} is sealed and waiting on the wire. Deliver it, or attack it first.</p>
      </div>
    )
  }
  const { error, expectedBefore, expectedAfter, to, note } = shown
  return (
    <div className={`verdict ${error ? 'rejected' : 'accepted'}`} role="status">
      <p><strong>{error ? 'Rejected' : 'Accepted'}</strong> <code>{error?.debug ?? 'Ok(WireFrame)'}</code></p>
      <p>
        {note}. {PEER[to]} <code>expected_recv_seq</code>{' '}
        {error ? `stays ${expectedAfter}` : `moves from ${expectedBefore} to ${expectedAfter}`}.
      </p>
    </div>
  )
}

function AuditLog({ log, shownId, onShow }: {
  log: LogEntry[]
  shownId: number | null
  onShow: (id: number) => void
}) {
  return (
    <div className="audit">
      <h3 id="audit-title">Audit log</h3>
      {log.length === 0 ? (
        <p>No deliveries yet. Every attempt is recorded here with its exact result.</p>
      ) : (
        <div className="table-scroll" tabIndex={0} role="region" aria-labelledby="audit-title">
          <table>
            <thead>
              <tr>
                <th scope="col">No.</th>
                <th scope="col">Attempt</th>
                <th scope="col">Verdict</th>
                <th scope="col">Result</th>
                <th scope="col">Delivered to</th>
                <th scope="col">expected_recv_seq</th>
                <th scope="col">Session</th>
              </tr>
            </thead>
            <tbody>
              {log.toReversed().map((entry) => (
                <tr key={entry.id} className={entry.id === shownId ? 'current' : undefined}>
                  <td>{entry.id}</td>
                  <td>
                    <button type="button" aria-pressed={entry.id === shownId} onClick={() => onShow(entry.id)}>
                      {LABELS[entry.attempt]}
                    </button>
                  </td>
                  <td>
                    <span className={`badge ${entry.error ? 'rejected' : 'accepted'}`}>
                      {entry.error ? 'Rejected' : 'Accepted'}
                    </span>
                  </td>
                  <td className="result"><code>{entry.error?.debug ?? 'Ok(WireFrame)'}</code></td>
                  <td>{PEER[entry.to]}</td>
                  <td>
                    {entry.error ? `${entry.expectedAfter}, unchanged` : `${entry.expectedBefore} to ${entry.expectedAfter}`}
                  </td>
                  <td><code>{entry.sessionId.slice(0, 8)}</code></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
