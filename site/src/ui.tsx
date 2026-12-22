import { useState, type ReactNode } from 'react'

export const REPO = 'https://github.com/05nercopolis/ipc-wire-guard'

/** Renders the `code` and **bold** spans used in README.md and SECURITY.md. */
export function Inline({ text }: { text: string }) {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((part, i) => {
    if (part.startsWith('`')) return <code key={i}>{part.slice(1, -1)}</code>
    if (part.startsWith('**')) return <strong key={i}>{part.slice(2, -2)}</strong>
    return part
  })
}

export function CopyButton({ text, what }: { text: string; what: string }) {
  const [state, setState] = useState<'Copy' | 'Copied' | 'Copy failed'>('Copy')
  const copy = async () => {
    setState(await navigator.clipboard.writeText(text).then(() => 'Copied' as const, () => 'Copy failed' as const))
    setTimeout(() => setState('Copy'), 2000)
  }
  return (
    <button type="button" className="button copy" onClick={copy}>
      <span aria-live="polite">{state}</span> <span className="sr-only">{what}</span>
    </button>
  )
}

/** `children` may lay the text out differently, but copying always yields `text`. */
export function CodeBlock({ text, what, children = text }: { text: string; what: string; children?: ReactNode }) {
  return (
    <div className="code-block">
      <CopyButton text={text} what={what} />
      <pre tabIndex={0} role="region" aria-label={what}>{children}</pre>
    </div>
  )
}
