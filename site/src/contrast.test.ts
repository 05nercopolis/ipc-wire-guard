import { readFileSync } from 'node:fs'
import { expect, test } from 'vitest'

const css = readFileSync('src/tokens.css', 'utf8')
const color = (name: string) => css.match(new RegExp(`--color-${name}: (#[0-9A-F]{6})`))![1]!

function luminance(hex: string) {
  const [r, g, b] = hex.slice(1).match(/../g)!.map((pair) => {
    const channel = parseInt(pair, 16) / 255
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4
  })
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!
}

const contrast = (a: string, b: string) => {
  const [hi, lo] = [luminance(color(a)), luminance(color(b))].sort((x, y) => y - x)
  return (hi! + 0.05) / (lo! + 0.05)
}

// `fail` on `panel` is just under 4.5:1, so red text only ever sits on canvas or recess.
test.each([
  ...['ink', 'muted', 'key', 'pass'].flatMap((text) => ['canvas', 'panel', 'recess'].map((ground) => [text, ground])),
  ['fail', 'canvas'], ['fail', 'recess'], ['canvas', 'ink'], ['canvas', 'key'],
])('%s text on %s meets WCAG AA', (text, ground) => {
  expect(contrast(text!, ground!)).toBeGreaterThanOrEqual(4.5)
})

test.each(['canvas', 'panel', 'recess'])('control borders on %s meet 3:1', (ground) => {
  expect(contrast('control', ground)).toBeGreaterThanOrEqual(3)
})
