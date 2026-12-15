import { randomBytes } from 'node:crypto'
import { lstatSync } from 'node:fs'
import { isAbsolute } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import * as events from './events.js'
import { Failure, Transport } from './stdio.js'
import * as m from './model.js'
import { check, matches } from './model.js'

export const requestId = () => randomBytes(16).toString('hex')
export const commandId = () => 'c' + randomBytes(15).toString('hex')

export class CellsError extends Error {
  constructor(operation, kind, reference) {
    super(operation + ' failed (' + kind + ')')
    this.name = 'CellsError'
    this.operation = operation
    this.kind = kind
    this.reference = reference
  }
}

export class OutcomeUnknown extends CellsError {
  constructor(operation, kind, reference) {
    super(operation, kind, reference)
    this.name = 'OutcomeUnknown'
    this.message = operation + ' outcome unknown (' + kind + '). Reconcile before further changes.'
  }
}

const targetKeys = ['cell_id', 'generation']
const reads = new Set(['preview_cell', 'list_cells', 'sandbox_status', 'download_file', events.tool])
const required = {
  preview_cell: ['class', 'image', 'ttl'],
  list_cells: [],
  create_cell: ['request_id', 'ttl'],
  sandbox_status: ['cell_id'],
  exec_cell: [...targetKeys, 'command_id', 'command'],
  upload_file: [...targetKeys, 'command_id', 'name', 'data'],
  download_file: [...targetKeys, 'name'],
  start_cell: targetKeys,
  stop_cell: targetKeys,
  delete_cell: targetKeys,
}
const optional = { list_cells: ['request_id'], create_cell: ['image', 'arch', 'class', 'network'] }

function checkTools(tools, subscribed) {
  const schemas = new Map()
  for (const tool of tools) {
    check(typeof tool.name === 'string' && !schemas.has(tool.name))
    schemas.set(tool.name, tool.inputSchema)
  }
  const expected = subscribed ? { ...required, [events.tool]: ['after', 'limit'] } : required
  for (const [name, names] of Object.entries(expected)) {
    const schema = schemas.get(name)
    check(schema?.type === 'object' && m.object(schema.properties))
    const keys = schema.required ?? []
    check(Array.isArray(keys) && keys.length === names.length && names.every(k => keys.includes(k)))
    check([...names, ...(optional[name] ?? [])].every(k => Object.hasOwn(schema.properties, k)))
    if (name === events.tool) {
      const { after, limit } = schema.properties
      check(Object.keys(schema.properties).length === 2 && schema.additionalProperties === false)
      check(after?.type === 'string' && limit?.type === 'integer' && limit.minimum === 1 && limit.maximum === 32)
    }
  }
}

function directory(path) {
  check(typeof path === 'string' && isAbsolute(path) && !/(?:^|\/)\.{1,2}(?:\/|$)/.test(path), 'directory')
  let info
  try { info = lstatSync(path.replace(/\/+$/, ''), { bigint: true }) }
  catch { throw new TypeError('Cannot inspect private directories') }
  check(info.isDirectory() && info.uid === BigInt(process.geteuid()) && (info.mode & 0o7777n) === 0o700n,
    'private directory')
  return info
}

function profile(options, launch) {
  m.fields(options, [], launch ? ['size', 'image', 'ttl', 'arch'] : ['size', 'image', 'ttl'])
  const { size = 'nano', image = 'ubuntu', ttl = 300 } = options
  check(m.profiles.has(size) && m.images.has(image), 'profile')
  check(m.integer(ttl, 15, launch ? 3600 : 86400), 'ttl')
  return { class: size, image, ttl }
}

function target(value, state) {
  const cell = m.cell(value)
  check(!state || cell.state === state, 'Cell state')
  return { cell_id: cell.id, generation: cell.generation }
}

function sameProfile(cell, spec) {
  return cell.network === 'none' && cell.image === m.images.get(spec.image)
    && cell.max_run_seconds === spec.ttl && m.sameResources(cell.resources, m.profiles.get(spec.class))
}

function commandKey(options) {
  m.fields(options, ['commandId'])
  const key = options.commandId
  check(matches(m.label, key), 'command ID')
  return key
}

const internal = Symbol('connected')
export class Client {
  #feed
  #runner
  #transport
  #tail = Promise.resolve()
  #closed = false
  #used = new Set()

  static async connect(config) {
    m.fields(config, ['executable', 'address', 'runner', 'credentials', 'journal'], ['timeoutMs', 'eventFeedId'])
    const { executable, address, runner, credentials, journal, timeoutMs = 180000, eventFeedId } = config
    check(typeof executable === 'string' && isAbsolute(executable) && !executable.includes('\0'), 'executable')
    check(matches(/^[^\s/\x00]{1,255}:[0-9]{1,5}$/, address), 'controller address')
    check(matches(m.label, runner) && runner !== 'operator', 'runner')
    check(m.integer(timeoutMs, 1, 3600000), 'timeout')
    const a = directory(credentials)
    const b = directory(journal)
    check(a.dev !== b.dev || a.ino !== b.ino, 'journal and credential directory')
    const env = {
      PATH: '/usr/bin:/bin', CELLS_API_ADDRESS: address, CELLS_RUNNER_PRINCIPAL: runner,
      CELLS_RUNNER_DIR: credentials, CELLS_COMPUTE_DIR: journal,
    }
    if (eventFeedId !== undefined) {
      check(matches(m.requestIdPattern, eventFeedId), 'event feed ID')
      env.CELLS_EVENT_FEED_ID = eventFeedId
    }
    let transport
    try {
      transport = await Transport.open(executable, env, timeoutMs)
      checkTools(transport.tools, eventFeedId !== undefined)
      return new Client(internal, runner, transport, eventFeedId)
    } catch (e) {
      await transport?.close()
      throw new CellsError('connect', e instanceof Failure ? e.kind : 'incompatible launcher')
    }
  }

  constructor(token, runner, transport, feed) {
    check(token === internal, 'constructor. Use Client.connect')
    this.#feed = feed
    this.#runner = runner
    this.#transport = transport
  }

  async close() {
    this.#closed = true
    await this.#transport.close()
  }

  // Queue a whole public operation, including any linked read-only checks.
  #enqueue(run) {
    const result = this.#tail.then(run)
    this.#tail = result.then(() => {}, () => {})
    return result
  }

  #call(tool, args, decode, expiry) {
    return this.#enqueue(() => this.#invoke(tool, args, decode, expiry))
  }

  async #invoke(tool, args, decode, expiry) {
    const reference = args.request_id ?? args.command_id ?? args.cell_id
    if (this.#closed) throw new CellsError(tool, 'closed', reference)
    const token = args.command_id ? args.cell_id + '/' + args.command_id
      : tool === 'create_cell' ? 'launch/' + args.request_id : null
    if (token) check(!this.#used.has(token), 'reused identifier')
    const issued = Math.floor(Date.now() / 1000)
    if (expiry !== undefined) check(issued < expiry, 'lease')
    let raw
    try { raw = await this.#transport.call(tool, args) }
    catch (e) {
      if (e instanceof Failure && !e.sent && e.kind === 'size') {
        throw new TypeError('Encoded request exceeds 72 KiB')
      }
      const sent = !(e instanceof Failure) || e.sent
      const kind = e instanceof Failure ? e.kind : 'transport'
      if (!reads.has(tool) && sent) {
        await this.close()
        throw new OutcomeUnknown(tool, kind, reference)
      }
      throw new CellsError(tool, kind, reference)
    }
    try {
      const decoded = decode(raw)
      if (tool === 'create_cell') {
        const key = args.request_id
        const inventory = await this.#transport.call('list_cells', { request_id: key })
        const found = m.assignments(inventory, this.#runner, key)
        const now = Math.floor(Date.now() / 1000)
        check(found.length === 1 && decoded.id === found[0].id)
        check(issued <= now && now < decoded.expires_at && decoded.expires_at >= issued + args.ttl - 5)
      }
      if (token) this.#used.add(token)
      return decoded
    } catch (e) {
      await this.close()
      const ErrorType = reads.has(tool) ? CellsError : OutcomeUnknown
      throw new ErrorType(tool, e instanceof Failure ? 'launch lookup failed' : 'invalid reply', reference)
    }
  }

  async preview(options = {}) {
    return this.#call('preview_cell', profile(options, false), m.assessment)
  }

  async listCells(key) {
    check(key === undefined || matches(m.requestIdPattern, key), 'request ID')
    return this.#call('list_cells', key ? { request_id: key } : {}, r => m.assignments(r, this.#runner, key))
  }

  async readEvents(options = {}) {
    return this.#eventPage(options)
  }

  #eventPage(options, idleUntil) {
    if (!this.#feed) throw new CellsError(events.tool, 'not configured')
    m.fields(options, [], ['after', 'limit'])
    const { after = this.#feed + '.0', limit = 16 } = options
    const offset = events.position(this.#feed, after)
    check(m.integer(limit, 1, 32), 'page size')
    return this.#enqueue(() => {
      // A command ahead of this idle poll may have consumed the wait window.
      if (idleUntil !== undefined && performance.now() >= idleUntil) return
      return this.#invoke(events.tool, { after, limit }, r => events.decode(r, this.#feed, offset, limit))
    })
  }

  async *subscribeEvents(options = {}) {
    m.fields(options, [], ['after', 'limit', 'maxPages', 'waitSeconds'])
    const { limit = 16, maxPages = 8, waitSeconds = 0 } = options
    check(m.integer(maxPages, 1, 8) && m.integer(waitSeconds, 0, 30), 'subscription bounds')
    let after = options.after
    const until = performance.now() + 1000 * waitSeconds
    let delivered = 0
    let idle = false
    while (delivered < maxPages) {
      const page = await this.#eventPage({ after, limit }, idle ? until : undefined)
      if (!page) return
      idle = !page.more
      if (page.events.length) {
        delivered++
        yield page
        after = page.cursor
        if (delivered === maxPages) return
      }
      if (idle) {
        const remaining = until - performance.now()
        if (remaining <= 0) return
        await delay(Math.min(500, remaining))
        if (performance.now() >= until) return
      }
    }
  }

  async status(cellId) {
    check(matches(m.cellId, cellId), 'Cell ID')
    return this.#call('sandbox_status', { cell_id: cellId }, r => m.cell(r, cellId))
  }

  async recover(key, options = {}) {
    check(matches(m.requestIdPattern, key), 'request ID')
    const spec = profile(options, false)
    check(spec.ttl <= 3600, 'ttl')
    return this.#enqueue(async () => {
      const found = await this.#invoke('list_cells', { request_id: key }, r => m.assignments(r, this.#runner, key))
      if (!found.length) throw new OutcomeUnknown('create_cell', 'no assignment', key)
      const id = found[0].id
      const cell = await this.#invoke('sandbox_status', { cell_id: id }, r => m.cell(r, id))
      if (!sameProfile(cell, spec)) throw new OutcomeUnknown('create_cell', 'profile mismatch', key)
      this.#used.add('launch/' + key)
      return cell
    })
  }

  async create(key, options = {}) {
    check(matches(m.requestIdPattern, key), 'request ID')
    const spec = profile(options, true)
    const { arch = 'amd64' } = options
    check(arch === 'amd64' || arch === 'arm64', 'architecture')
    return this.#call('create_cell', { ...spec, arch, request_id: key, network: 'isolated' }, raw => {
      const c = m.cell(raw)
      check(c.state === 'running' && c.generation === 1 && sameProfile(c, spec))
      return c
    })
  }

  async exec(cell, command, options) {
    check(m.textSize(command, 1024) > 0 && command.trim(), 'command')
    const args = { ...target(cell, 'running'), command, command_id: commandKey(options) }
    return this.#call('exec_cell', args, m.output, cell.expires_at)
  }

  async upload(cell, name, data, options) {
    check(matches(m.filename, name), 'filename')
    const size = m.textSize(data, 16384)
    const args = { ...target(cell, 'running'), name, data, command_id: commandKey(options) }
    return this.#call('upload_file', args, raw => {
      m.fields(raw, ['bytes', 'sha256'])
      check(raw.bytes === size && raw.sha256 === m.sha256(data))
      return Object.freeze(raw)
    }, cell.expires_at)
  }

  async download(cell, name) {
    check(matches(m.filename, name), 'filename')
    return this.#call('download_file', { ...target(cell, 'running'), name }, m.download, cell.expires_at)
  }

  async #transition(value, start) {
    const before = m.cell(value)
    const args = target(before, start ? 'stopped' : 'running')
    return this.#call(start ? 'start_cell' : 'stop_cell', args, raw => {
      const c = m.cell(raw, before.id)
      check(c.state === (start ? 'running' : 'stopped') && c.generation === before.generation + Number(start))
      check(c.image === before.image && c.network === before.network && c.expires_at === before.expires_at &&
        c.max_run_seconds === before.max_run_seconds && m.sameResources(c.resources, before.resources))
      return c
    }, before.expires_at)
  }

  stop(cell) { return this.#transition(cell, false) }
  start(cell) { return this.#transition(cell, true) }

  async delete(cell) {
    const args = target(cell)
    return this.#call('delete_cell', args, raw => {
      m.fields(raw, ['cell_id', 'unit_removed', 'disk_removed'])
      check(raw.cell_id === args.cell_id && raw.disk_removed === true && raw.unit_removed === true)
      return Object.freeze(raw)
    }, cell.expires_at)
  }
}
