// Wire decoding is shared by every read, launch and lifecycle transition.
import { createHash } from 'node:crypto'

export const profiles = new Map([
  ['nano', { vcpu: 1, memory_mib: 512, disk_gib: 1 }],
  ['micro', { vcpu: 1, memory_mib: 1024, disk_gib: 4 }],
])
export const images = new Map([['ubuntu', 'ubuntu:24.04'], ['busybox', 'busybox']])
export const label = /^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/
export const cellId = /^c-[0-9a-f]{32}$/
export const requestIdPattern = /^[0-9a-f]{32}$/
export const filename = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/
export const sha256 = s => createHash('sha256').update(s, 'utf8').digest('hex')
export const matches = (pattern, value) => typeof value === 'string' && pattern.test(value)
export const integer = (v, low, high) => Number.isSafeInteger(v) && v >= low && v <= high
export const object = v => v !== null && typeof v === 'object' && !Array.isArray(v)

export function check(ok, field = 'launcher reply') {
  if (!ok) throw new TypeError('Invalid ' + field)
}

export function fields(value, keys, optional = []) {
  check(object(value) && keys.every(k => Object.hasOwn(value, k))
    && Object.keys(value).every(k => keys.includes(k) || optional.includes(k)))
}

export function textSize(text, limit) {
  check(typeof text === 'string' && text.length <= limit && text.isWellFormed() && !text.includes('\0'), 'text')
  const size = Buffer.byteLength(text)
  check(size <= limit, 'text length')
  return size
}

export function cell(value, expectedId) {
  fields(value, ['id', 'generation', 'state', 'image', 'network', 'expires_at', 'max_run_seconds', 'resources'])
  const { id, generation, state, image, network, expires_at, max_run_seconds, resources } = value
  check(matches(cellId, id) && (expectedId === undefined || expectedId === id), 'Cell ID')
  check(integer(generation, 1, Number.MAX_SAFE_INTEGER) && ['running', 'stopped'].includes(state))
  check(['ubuntu:24.04', 'busybox'].includes(image) && ['none', 'internet', 'project'].includes(network))
  check(network === 'none' || image === 'ubuntu:24.04')
  const now = Math.floor(Date.now() / 1000)
  check(integer(max_run_seconds, 15, 3600) && integer(expires_at, now + 1, now + max_run_seconds + 5), 'lease')
  fields(resources, ['vcpu', 'memory_mib', 'disk_gib'])
  const { vcpu, memory_mib, disk_gib } = resources
  check(vcpu === 1 && integer(memory_mib, 512, 1024) && memory_mib % 128 === 0 && integer(disk_gib, 1, 4))
  return Object.freeze({ id, generation, state, image, network, expires_at, max_run_seconds,
    resources: Object.freeze({ vcpu, memory_mib, disk_gib }) })
}

export function sameResources(a, b) {
  return a.vcpu === b.vcpu && a.memory_mib === b.memory_mib && a.disk_gib === b.disk_gib
}

export function assignments(raw, runner, key) {
  fields(raw, ['cells'])
  const { cells } = raw
  check(Array.isArray(cells) && cells.length <= (key ? 1 : 8))
  const ids = new Set()
  const names = new Set()
  for (const row of cells) {
    fields(row, ['id', 'name'])
    check(matches(cellId, row.id) && matches(/^sandbox-[0-9a-f]{12}$/, row.name))
    if (key) {
      // The launcher filters by the full key. Check the public name too.
      const digest = sha256('cells/compute/v1/' + runner + '/launch/' + key)
      check(row.name === 'sandbox-' + digest.slice(0, 12))
    }
    check(!ids.has(row.id) && !names.has(row.name))
    ids.add(row.id)
    names.add(row.name)
    Object.freeze(row)
  }
  return Object.freeze(cells)
}

export function assessment(raw) {
  fields(raw, ['decision', 'reasons'])
  const { decision, reasons } = raw
  check(['fits', 'blocked', 'unknown'].includes(decision))
  check(Array.isArray(reasons) && reasons.length <= 32 && new Set(reasons).size === reasons.length)
  check(reasons.every(v => matches(/^[a-z][a-z0-9_]{0,63}$/, v)) && (decision === 'fits') === !reasons.length)
  Object.freeze(reasons)
  return Object.freeze(raw)
}

export function output(raw) {
  fields(raw, ['exit_code', 'untrusted_output', 'truncated'])
  const { exit_code, untrusted_output, truncated } = raw
  check(integer(exit_code, -(2 ** 31), 2 ** 31 - 1) && typeof truncated === 'boolean')
  check(typeof untrusted_output === 'string' && untrusted_output.isWellFormed())
  const count = Array.from(untrusted_output).length
  check(count <= 4096 && (!truncated || count === 4096))
  return Object.freeze(raw)
}

export function download(raw) {
  fields(raw, ['untrusted_text', 'sha256'])
  textSize(raw.untrusted_text, 16384)
  check(raw.sha256 === sha256(raw.untrusted_text))
  return Object.freeze(raw)
}
