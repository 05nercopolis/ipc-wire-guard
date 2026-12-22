import { Fragment, useState } from 'react'
import spec from './generated/spec.json'
import { ATTEMPTS, type Session } from './PacketLab'
import { canonicalJson, type WireFrame } from './protocol/wire'
import { CodeBlock, Inline } from './ui'

const schemaLines = spec.schema.split('\n')

/** Line range of one entry under "properties" in the pretty-printed schema. */
function propertyLines(name: string): [number, number] {
  const start = schemaLines.findIndex((line) => line.startsWith(`    "${name}": {`))
  if (schemaLines[start]!.includes('{}')) return [start, start]
  return [start, schemaLines.findIndex((line, i) => i > start && line.startsWith('    }'))]
}

export function Schema() {
  const [selected, setSelected] = useState('mac')
  const [from, to] = propertyLines(selected)
  const field = spec.fields.find(({ name }) => name === selected)!
  return (
    <section id="schema" aria-labelledby="schema-title">
      <h2 id="schema-title">Six fields, and nothing else</h2>
      <p>
        Select a field to find its rule in the exported JSON Schema (Draft 2020-12). Any seventh top-level field fails
        as <code>WireError::InvalidJson</code>.
      </p>
      <div className="schema">
        <div>
          <div className="field-list" role="group" aria-label="Frame fields">
            {spec.fields.map(({ name, type }) => (
              <button key={name} type="button" aria-pressed={name === selected} onClick={() => setSelected(name)}>
                <span>{name}</span><small>{type}</small>
              </button>
            ))}
          </div>
          <p className="constraint" role="status"><Inline text={field.constraints} /></p>
        </div>
        <CodeBlock what="JSON Schema" text={spec.schema}>
          {schemaLines.map((line, i) => (
            <span key={i} className={i >= from && i <= to ? 'marked' : undefined}>{`${line}\n`}</span>
          ))}
        </CodeBlock>
      </div>
    </section>
  )
}

function Command({ what, parts }: { what: string; parts: string[] }) {
  return (
    <CodeBlock what={what} text={parts.join(' ')}>
      {parts.map((part) => <Fragment key={part}><span className="flag">{part}</span>{' '}</Fragment>)}
    </CodeBlock>
  )
}

function LiveRecipes({ session }: { session: Session }) {
  const { secret, sessionId, direction, line } = session
  const { seq, kind, payload } = JSON.parse(line) as WireFrame
  const common = [`--secret ${secret}`, `--session ${sessionId}`, `--direction ${direction}`]
  return (
    <>
      <article>
        <h3>sign</h3>
        <Command
          what="sign command"
          parts={['ipc-wire-guard sign', ...common, `--seq ${seq}`, `--kind ${kind}`, `--payload '${canonicalJson(payload)}'`]}
        />
        <p>Prints this line:</p>
        <CodeBlock what="expected sign output" text={line} />
      </article>
      <article>
        <h3>verify</h3>
        <Command
          what="verify command"
          parts={[
            'ipc-wire-guard verify', ...common, `--expected-seq ${seq}`, `--allow-kind ${kind}`, '--max-bytes 65536',
            `--line '${line}'`,
          ]}
        />
        <p>Exits 0 when the frame is valid, 1 when it is rejected and 2 on bad arguments.</p>
      </article>
    </>
  )
}

export function CliReference({ session }: { session: Session | null }) {
  return (
    <section id="cli" aria-labelledby="cli-title">
      <h2 id="cli-title">Check this page with the Rust CLI</h2>
      <p>
        These commands carry the lab's current session. Run <code>sign</code> and you get the last genuine frame back,
        byte for byte. They paste into bash, zsh and PowerShell 7.3 or later.
      </p>
      <div className="recipes">
        {session && <LiveRecipes session={session} />}
        <article>
          <h3>keygen</h3>
          <CodeBlock what="keygen command" text="ipc-wire-guard keygen" />
          <p>Prints a fresh 256-bit secret and 128-bit session ID as JSON.</p>
        </article>
        <article>
          <h3>schema</h3>
          <CodeBlock what="schema command" text="ipc-wire-guard schema" />
          <p>Prints the JSON Schema shown above.</p>
        </article>
      </div>
      <details>
        <summary>Full usage text</summary>
        <CodeBlock what="usage text" text={spec.usage} />
      </details>
    </section>
  )
}

export function Errors() {
  const attacksFor = (variant: string) =>
    ATTEMPTS.filter(({ id, expect }) =>
      expect === variant || (id === 'transplant' && ['SessionMismatch', 'MacMismatch'].includes(variant)),
    ).map(({ label }) => label)
  return (
    <section id="errors" aria-labelledby="errors-title">
      <h2 id="errors-title">Every way a frame can fail</h2>
      <p>All {spec.errors.length} <code>WireError</code> variants, with the message each one prints.</p>
      <table className="stacked">
        <thead>
          <tr><th scope="col">WireError</th><th scope="col">Message</th><th scope="col">Lab attack</th></tr>
        </thead>
        <tbody>
          {spec.errors.map(({ variant, message }) => (
            <tr key={variant}>
              <th scope="row"><code>{variant}</code></th>
              <td data-label="Message"><code>{message}</code></td>
              <td data-label="Lab attack">{attacksFor(variant).join(', ') || 'Not in the lab'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  )
}

export function ThreatModel() {
  return (
    <section id="threat-model" aria-labelledby="threat-title">
      <h2 id="threat-title">What it stops, and what it leaves to you</h2>
      <div className="scope">
        <h3>Not a goal: confidentiality</h3>
        <p><Inline text={spec.scope} /></p>
      </div>
      <table className="stacked stride">
        <thead>
          <tr>
            <th scope="col">Threat</th>
            <th scope="col">Local IPC attack vector</th>
            <th scope="col">Control</th>
            <th scope="col">Caller responsibility</th>
          </tr>
        </thead>
        <tbody>
          {spec.stride.map(({ threat, vector, control, caller }) => (
            <tr key={threat}>
              <th scope="row"><Inline text={threat} /></th>
              <td data-label="Attack vector"><Inline text={vector} /></td>
              <td data-label="Control"><Inline text={control} /></td>
              <td data-label="Caller responsibility"><Inline text={caller} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  )
}
