import { useState } from 'react'
import { Figures } from './Figures'
import spec from './generated/spec.json'
import { PacketLab, type Session } from './PacketLab'
import { CliReference, Errors, Schema, ThreatModel } from './Reference'
import { REPO } from './ui'

const NAV = [
  ['#lab', 'Packet lab'],
  ['#derivation', 'Keys and transcript'],
  ['#schema', 'Schema'],
  ['#cli', 'CLI'],
  ['#errors', 'Errors'],
  ['#threat-model', 'Threat model'],
] as const

export function App() {
  const [session, setSession] = useState<Session | null>(null)
  return (
    <>
      <a className="skip-link" href="#lab">Skip to the packet lab</a>
      <header className="masthead">
        <div>
          <h1>ipc-wire-guard <span className="version">v1</span></h1>
          <p>Replay-proof, reflection-proof, direction-authenticated NDJSON framing for local IPC.</p>
        </div>
        <dl className="title-block">
          <div><dt>Primitives</dt><dd>HKDF-SHA256 + HMAC-SHA256 + ZeroizeOnDrop</dd></div>
          <div><dt>Crate</dt><dd>{spec.version}, MIT</dd></div>
          <div><dt>Source</dt><dd><a href={REPO}>GitHub</a></dd></div>
          <div><dt>Security</dt><dd><a href={`${REPO}/blob/main/SECURITY.md`}>SECURITY.md</a></dd></div>
        </dl>
        <nav aria-label="Sections">
          {NAV.map(([href, label]) => <a key={href} href={href}>{label}</a>)}
        </nav>
      </header>
      <main>
        <PacketLab onSession={setSession} />
        <Figures session={session} />
        <Schema />
        <CliReference session={session} />
        <Errors />
        <ThreatModel />
      </main>
      <footer>
        <p>
          Everything on this page runs in your browser with the Web Crypto API. Nothing is sent anywhere, and the
          secrets shown are throwaway.
        </p>
        <p>
          <a href={`${REPO}/security/advisories/new`}>Report a vulnerability</a>
          <a href={`${REPO}/blob/main/LICENSE`}>MIT license</a>
        </p>
      </footer>
    </>
  )
}
