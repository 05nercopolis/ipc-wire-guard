// @vitest-environment jsdom
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { App } from './App'

vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)

let root: Root
let host: HTMLElement
const settle = () => act(() => new Promise((resolve) => setTimeout(resolve, 100)))
const button = (label: string) =>
  [...host.querySelectorAll('button')].find((element) => element.textContent!.includes(label))!
const radio = (index: number) => host.querySelectorAll<HTMLInputElement>('input[type=radio]')[index]!
const verdict = () => host.querySelector('.verdict')!.textContent

beforeEach(async () => {
  host = document.body.appendChild(document.createElement('div'))
  root = createRoot(host)
  await act(async () => root.render(<App />))
  await settle()
})
afterEach(() => act(async () => root.unmount()))

test.each([
  ['direction change, then rotate', () => { radio(1).click(); button('Rotate session').click() }],
  ['rotate, then direction change', () => { button('Rotate session').click(); radio(1).click() }],
])('%s in the same tick leaves a working server_to_client lab', async (_name, clicks) => {
  await act(async () => clicks())
  await settle()
  expect(radio(1).checked).toBe(true)
  await act(async () => button('Send valid frame').click())
  await settle()
  expect(verdict()).toContain('ClientEndpoint expected_recv_seq moves from 1 to 2')
})

test('a click after a queued direction change attacks the new direction', async () => {
  await act(async () => { radio(1).click(); button('Reflect back to sender').click() })
  await settle()
  expect(verdict()).toContain('WireError::MacMismatch')
  expect(verdict()).toContain('ServerEndpoint expected_recv_seq stays 1')
})
