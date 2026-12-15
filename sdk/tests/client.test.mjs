import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { Client, OutcomeUnknown, CellsError, requestId, commandId } from '@bitop/cells'

const digest = data => createHash('sha256').update(data).digest('hex')
const key = 'a'.repeat(32)
const id = 'c-' + '1'.repeat(32)
const name = 'sandbox-' + digest('cells/compute/v1/runner/launch/' + key).slice(0, 12)
const live = {
  id, state: 'running', generation: 1, image: 'ubuntu:24.04', network: 'none',
  expires_at: Math.floor(Date.now() / 1000) + 300, max_run_seconds: 300,
  resources: { vcpu: 1, memory_mib: 512, disk_gib: 1 },
}
const removed = { cell_id: id, disk_removed: true, unit_removed: true }
const step = (name, result = {}, fault = 'normal') => ({ name, result, fault })
const read = step('sandbox_status', live)
const empty = step('list_cells', { cells: [] })
const listed = step('list_cells', { cells: [{ name, id }] })
const feed = '0123456789abcdef'.repeat(2)
const events = { mode: 'events', eventFeedId: feed }
const eventTool = 'read_runner_events'
const cursor = n => `${feed}.${n}`
const eventPage = (n, events = [], more = false) => ({ cursor: cursor(n), events, more })
const eventCall = (n, limit = 16) => ({ name: eventTool, arguments: { after: cursor(n), limit } })
const pending = { cursor: cursor(1), at: 20, operation_id: key, action: 'create', state: 'pending', cell_id: null }
const created = { ...pending, cursor: cursor(2), at: 10, state: 'ok', cell_id: id }
const eventError = e => e instanceof CellsError && !(e instanceof OutcomeUnknown)
  && !e.message.includes('FAKE_PRIVATE_DIAGNOSTIC')
process.env.TEST_AMBIENT = 'omitted'
process.env.CELLS_TASK_MODE = 'submit'
process.env.CELLS_EVENT_FEED_ID = key

function fixture(t) {
  const journal = mkdtempSync(join(tmpdir(), 'cells-sdk-'))
  const credentials = join(journal, 'credentials')
  mkdirSync(credentials, { mode: 0o700 })
  const config = { executable: join(import.meta.dirname, 'peer.py'), runner: 'runner',
    address: 'localhost:7446', journal, credentials, timeoutMs: 3000 }
  const clients = []
  t.after(async () => {
    await Promise.all(clients.map(c => c.close()))
    rmSync(journal, { recursive: true })
  })
  async function connect(steps = [], { mode, ...opts } = {}) {
    writeFileSync(join(journal, 'plan.json'), JSON.stringify({ mode, steps, feed: opts.eventFeedId }))
    const client = await Client.connect({ ...config, ...opts })
    clients.push(client)
    return client
  }
  function calls() {
    const file = join(journal, 'calls.jsonl')
    return (existsSync(file) ? readFileSync(file, 'utf8') : '').split('\n').filter(Boolean).map(s => JSON.parse(s))
  }
  return { connect, calls, config }
}

test('public methods, immutable snapshots, split UTF-8 and final frame on exit', async t => {
  const { connect, calls } = fixture(t)
  const output = { untrusted_output: 'résumé\n', exit_code: 17, truncated: false }
  const data = '✓\n'
  const sha256 = digest(data)
  const again = { ...live, generation: 2 }
  const steps = [
    step('preview_cell', { decision: 'blocked', reasons: ['runner_policy'] }),
    empty, step('create_cell', live), listed, listed, read,
    step('exec_cell', output, 'split'), step('upload_file', { bytes: 4, sha256 }),
    step('download_file', { sha256, untrusted_text: data }),
    step('stop_cell', { ...live, state: 'stopped' }), step('start_cell', again),
    step('delete_cell', removed, 'final'),
  ]
  const c = await connect(steps)
  assert.equal((await c.preview({ ttl: 3601 })).decision, 'blocked')
  assert.deepEqual(await c.listCells(), [])
  const cell = await c.create(key, { arch: 'arm64' })
  assert.ok(Object.isFrozen(cell) && Object.isFrozen(cell.resources))
  assert.deepEqual(await c.recover(key), cell)
  assert.deepEqual(await c.exec(cell, 'exit 17', { commandId: 'run' }), output)
  assert.equal((await c.upload(cell, 'a.txt', data, { commandId: 'put' })).sha256, sha256)
  assert.equal((await c.download(cell, 'a.txt')).untrusted_text, data)
  const newer = await c.start(await c.stop(cell))
  assert.deepEqual(newer, again)
  assert.deepEqual(await c.delete(newer), removed)
  await Promise.all([c.close(), c.close()])
  await assert.rejects(c.status(id), CellsError)
  const requests = calls()
  assert.deepEqual(requests.map(r => r.name), steps.map(s => s.name))
  assert.deepEqual(requests[2].arguments, {
    request_id: key, class: 'nano', image: 'ubuntu', ttl: 300, arch: 'arm64', network: 'isolated',
  })
  assert.deepEqual(requests[3].arguments, { request_id: key })
  assert.deepEqual(requests.at(-1).arguments, { cell_id: id, generation: 2 })
})

test('invalid settings, discovery and unavailable executables', async t => {
  const { connect, config, calls } = fixture(t)
  for (const mode of ['missing', 'incompatible', 'version']) {
    await assert.rejects(connect([], { mode }), CellsError)
  }
  for (const args of [{ credentials: config.journal }, { executable: 'mcp' },
    { runner: 'operator' }, { timeoutMs: 0 }, { unlisted: true }]) {
    await assert.rejects(connect([], args), TypeError)
  }
  await assert.rejects(connect([], { executable: join(config.journal, 'missing') }), CellsError)
  chmodSync(config.credentials, 0o755)
  await assert.rejects(connect(), TypeError)
  assert.deepEqual(calls(), [])
})

test('event discovery is opt-in and invalid settings never reach the peer', async t => {
  const { connect, calls } = fixture(t)
  const ordinary = await connect()
  await assert.rejects(async () => ordinary.readEvents(), eventError)
  await assert.rejects(async () => ordinary.subscribeEvents().next(), eventError)
  for (const mode of ['missing_events', 'event_string', 'event_range']) {
    await assert.rejects(connect([], { mode, eventFeedId: feed }), eventError)
  }
  for (const eventFeedId of ['', feed.slice(1), 'g'.repeat(32), feed.toUpperCase(), feed + '\n', 1]) {
    await assert.rejects(connect([], { eventFeedId }), TypeError)
  }
  const c = await connect([], events)
  for (const after of [1, key + '.1', cursor('01'), cursor('1\n'), cursor(2 ** 53)]) {
    await assert.rejects(async () => c.readEvents({ after }), TypeError)
  }
  for (const limit of [0, 33, true, 1.5]) {
    await assert.rejects(async () => c.readEvents({ limit }), TypeError)
  }
  for (const opts of [{ after: key + '.1' }, { limit: 0 }, { maxPages: 0 }, { maxPages: 9 },
    { maxPages: true }, { waitSeconds: -1 }, { waitSeconds: 31 }, { waitSeconds: true }, { waitSeconds: 0.5 }]) {
    await assert.rejects(async () => c.subscribeEvents(opts).next(), TypeError)
  }
  assert.deepEqual(calls(), [])
})

test('frozen event pages follow cursors even when time regresses', async t => {
  const { connect, calls } = fixture(t)
  const raw = eventPage(2, [pending, created])
  const c = await connect([step(eventTool, raw), step(eventTool, eventPage(2))], events)
  const page = await c.readEvents()
  assert.deepEqual(page, raw)
  assert.ok(Object.isFrozen(page) && Object.isFrozen(page.events) && page.events.every(Object.isFrozen))
  assert.deepEqual(await c.readEvents({ after: page.cursor, limit: 32 }), eventPage(2))
  assert.deepEqual(calls(), [eventCall(0), eventCall(2, 32)])
})

test('lazy event subscription stops at the tail or page budget', async t => {
  const { connect, calls } = fixture(t)
  const first = step(eventTool, eventPage(1, [pending], true))
  const c = await connect([listed, first, listed, step(eventTool, eventPage(2, [created])),
    step(eventTool, eventPage(2)), first], events)
  const pages = c.subscribeEvents({ limit: 1 })
  await c.listCells(key) // An unrelated call must run before each pull, without prefetch.
  assert.equal((await pages.next()).value.cursor, cursor(1))
  await c.listCells(key)
  const rest = []
  for await (const page of pages) rest.push(page.cursor)
  assert.deepEqual(rest, [cursor(2)])
  assert.equal((await c.subscribeEvents({ after: cursor(2) }).next()).done, true)
  const capped = c.subscribeEvents({ limit: 1, maxPages: 1, waitSeconds: 30 })
  assert.equal((await capped.next()).value.cursor, cursor(1))
  assert.equal((await capped.next()).done, true)
  const lookup = { name: 'list_cells', arguments: { request_id: key } }
  assert.deepEqual(calls(), [lookup, eventCall(0, 1), lookup, eventCall(1, 1), eventCall(2), eventCall(0, 1)])
})

test('idle polls reuse the checkpoint until a page arrives', async t => {
  const { connect, calls } = fixture(t)
  const c = await connect([step(eventTool, eventPage(0)), step(eventTool, eventPage(1, [pending]))], events)
  const seen = []
  for await (const page of c.subscribeEvents({ maxPages: 1, waitSeconds: 3 })) seen.push(page.cursor)
  assert.deepEqual(seen, [cursor(1)])
  assert.deepEqual(calls(), [eventCall(0), eventCall(0)])
})

test('idle poll queued behind a slow command cannot start after its deadline', async t => {
  const { connect, calls } = fixture(t)
  const c = await connect([step(eventTool, eventPage(1, [pending])), { ...empty, fault: 'slow' }], events)
  const pages = c.subscribeEvents({ waitSeconds: 1 })
  assert.equal((await pages.next()).value.cursor, cursor(1))
  const busy = c.listCells()
  assert.equal((await pages.next()).done, true)
  await busy
  assert.deepEqual(calls().map(r => r.name), [eventTool, 'list_cells'])
})

test('corrupt event pages and torn frames retire the client', async t => {
  const { connect, calls } = fixture(t)
  const bad = [
    eventPage(1, [{ ...pending, cell_id: id }]), eventPage(1, [{ ...pending, extra: true }]),
    eventPage(1, [{ ...pending, cursor: key + '.1' }]),
    eventPage(1, [pending, pending]), eventPage(2, [created]), eventPage(1, [pending, created]),
    eventPage(3, [pending, created, { ...created, cursor: cursor(3) }]),
    eventPage(1, [pending], true), eventPage(1),
  ]
  const replies = [...bad.map(raw => step(eventTool, raw)), step(eventTool, {}, 'malformed'), step(eventTool, {}, 'torn')]
  for (const [i, reply] of replies.entries()) {
    const c = await connect([reply, listed], events)
    await assert.rejects(c.readEvents({ limit: 2 }), eventError, JSON.stringify(reply))
    await assert.rejects(c.listCells(key), eventError)
    await c.close()
    assert.deepEqual(calls(), Array(i + 1).fill(eventCall(0, 2)))
  }
})

test('lost event reply resumes only from an explicit checkpoint', async t => {
  const { connect, calls } = fixture(t)
  const c = await connect([step(eventTool, eventPage(1, [pending], true)), step(eventTool, {}, 'eof')], events)
  const pages = c.subscribeEvents({ limit: 1 })
  const after = (await pages.next()).value.cursor
  await assert.rejects(pages.next(), eventError)
  await assert.rejects(c.readEvents({ after, limit: 1 }), eventError)
  const fresh = await connect([step(eventTool, eventPage(2, [created]))], events)
  assert.equal((await fresh.readEvents({ after, limit: 1 })).cursor, cursor(2))
  assert.deepEqual(calls(), [eventCall(0, 1), eventCall(1, 1), eventCall(1, 1)])
})

test('stale event cursors never reset to the beginning', async t => {
  const { connect, calls } = fixture(t)
  const replies = [step(eventTool, eventPage(1, [pending])),
    step(eventTool, eventPage(2, [created]), 'tool'), step(eventTool, {}, 'rpc')]
  for (const reply of replies) {
    const c = await connect([reply], events)
    await assert.rejects(c.readEvents({ after: cursor(1) }), eventError)
  }
  assert.deepEqual(calls(), Array(replies.length).fill(eventCall(1)))
})

test('reject stale or invalid input before sending', async t => {
  const { connect, calls } = fixture(t)
  const c = await connect()
  const cmd = { commandId: commandId() }
  assert.match(requestId(), /^[a-f0-9]{32}$/)
  assert.match(cmd.commandId, /^[a-z][a-f0-9]{30}$/)
  for (const action of [
    () => c.create('A'.repeat(32)), () => c.create(key, { network: 'internet' }),
    () => c.create(key, { ttl: 14 }), () => c.preview({ arch: 'arm64' }),
    () => c.listCells(null), () => c.recover(), () => c.status(id + '\n'),
    () => c.exec(live, '🚀'.repeat(257), cmd), () => c.exec(live, '\0', cmd),
    () => c.exec(live, 'true', { commandId: 'test-' }), () => c.start(live),
    () => c.stop({ ...live, generation: true }), () => c.stop({ ...live, expires_at: 1 }),
    () => c.upload(live, '../x', 'ok', cmd), () => c.upload(live, 'x', 'é'.repeat(8193), cmd),
    () => c.exec(live, '\ud800', cmd),
  ]) await assert.rejects(action(), TypeError)
  assert.deepEqual(calls(), [])
})

test('lost, partial, malformed and failed launch replies spend one call', async t => {
  const { connect, calls } = fixture(t)
  for (const fault of ['eof', 'tool', 'rpc', 'partial', 'oversized', 'malformed', 'missing', 'wrong_id', 'duplicate']) {
    const before = calls().length
    const c = await connect([step('create_cell', live, fault)], { timeoutMs: fault === 'partial' ? 750 : 3000 })
    await assert.rejects(c.create(key), e => {
      assert.ok(e instanceof OutcomeUnknown)
      assert.equal(e.reference, key)
      assert.doesNotMatch(e.stack, /FAKE_PRIVATE_DIAGNOSTIC/)
      return true
    })
    await c.close()
    assert.equal(calls().length, before + 1)
  }
  const c = await connect([empty])
  await assert.rejects(c.recover(key), OutcomeUnknown)
  assert.equal(calls().at(-1).name, 'list_cells')
})

test('change confirmation checks the complete profile and receipt', async t => {
  const { connect } = fixture(t)
  for (const raw of [{ ...live, generation: true }, { ...live, network: 'internet' },
    { ...live, id: 'c-' + 'f'.repeat(32) }, { ...live, expires_at: Math.floor(Date.now() / 1000) + 3 },
    { ...live, state: 'stopped' }, { ...live, unexpected: 0 }, { ...live, resources: { ...live.resources, disk_gib: 3 } }]) {
    const c = await connect([step('create_cell', raw), listed])
    await assert.rejects(c.create(key), OutcomeUnknown)
  }
  for (const [tool, raw, execute] of [
    ['delete_cell', { ...removed, disk_removed: 1 }, c => c.delete(live)],
    ['delete_cell', { ...removed, cell_id: 'c-' + 'b'.repeat(32) }, c => c.delete(live)],
    ['stop_cell', { ...live, state: 'stopped', expires_at: live.expires_at - 1 }, c => c.stop(live)],
    ['exec_cell', { exit_code: true, truncated: false, untrusted_output: '' }, c => c.exec(live, 'private', { commandId: 'run' })],
    ['upload_file', { bytes: 1, sha256: '0'.repeat(64) }, c => c.upload(live, 'x', 'a', { commandId: 'put' })],
  ]) {
    const c = await connect([step(tool, raw)])
    await assert.rejects(execute(c), e => e instanceof OutcomeUnknown && !e.message.includes('private'))
  }
})

test('corrupt reads and unrelated assignments cannot establish recovery', async t => {
  const { connect } = fixture(t)
  for (const cells of [[{ id, name: 'sandbox-0123456789ab' }], [{ id, name }, { id, name }], [[]]]) {
    const c = await connect([step('list_cells', { cells })])
    await assert.rejects(c.recover(key), CellsError)
    await c.close()
  }
  const c = await connect([step('download_file', { untrusted_text: 'text', sha256: '0'.repeat(64) })])
  await assert.rejects(c.download(live, 'file'), e => e instanceof CellsError && !(e instanceof OutcomeUnknown))
})

test('queued calls serialize, interruption distinguishes work already sent', async t => {
  const { connect, calls } = fixture(t)
  const c = await connect([...Array(8).fill(empty), step('create_cell', {}, 'partial')])
  assert.deepEqual(await Promise.all(Array.from({ length: 8 }, () => c.listCells())), Array(8).fill([]))
  const pending = assert.rejects(c.create(key), OutcomeUnknown)
  const queued = assert.rejects(c.delete(live), e => e instanceof CellsError && !(e instanceof OutcomeUnknown))
  const end = Date.now() + 2000
  while (calls().length < 9 && Date.now() < end) await delay(10)
  assert.equal(calls().length, 9)
  await Promise.all([c.close(), pending, queued])
  assert.deepEqual(calls().slice(8).map(r => r.name), ['create_cell'])
})

test('a sent tool or RPC failure retires the client before the next queued change', async t => {
  const { connect, calls } = fixture(t)
  for (const fault of ['tool', 'rpc']) {
    const client = await connect([step('exec_cell', {}, fault), step('delete_cell', removed)])
    const work = client.exec(live, 'true', { commandId: 'run' })
    const deletion = client.delete(live)
    await Promise.all([
      assert.rejects(work, e => e instanceof OutcomeUnknown && e.kind === fault && e.reference === 'run'),
      assert.rejects(deletion, e => e instanceof CellsError && !(e instanceof OutcomeUnknown) && e.kind === 'closed'),
    ])
  }
  assert.deepEqual(calls().map(row => row.name), ['exec_cell', 'exec_cell'])
})

test('lost launch recovers on a new client before a queued deletion', async t => {
  const { connect, calls } = fixture(t)
  const first = await connect([step('create_cell', live, 'eof')])
  await assert.rejects(first.create(key), e => e instanceof OutcomeUnknown && e.reference === key)
  const fresh = await connect([listed, read, step('delete_cell', removed)])
  const recovery = fresh.recover(key, { size: 'nano', image: 'ubuntu', ttl: 300 })
  const deletion = fresh.delete(live)
  assert.deepEqual(await Promise.all([recovery, deletion]), [live, removed])
  await assert.rejects(fresh.create(key), TypeError)
  assert.deepEqual(calls().map(row => row.name), ['create_cell', 'list_cells', 'sandbox_status', 'delete_cell'])
  assert.deepEqual(calls()[1].arguments, { request_id: key })
})

test('missing launch binding, failed verification and mismatched recovered profile stay uncertain', async t => {
  const { connect, calls } = fixture(t)
  for (const lookup of [empty, step('list_cells', {}, 'eof')]) {
    const c = await connect([step('create_cell', { ...live, expires_at: Math.floor(Date.now()/1000) + 300 }), lookup])
    await assert.rejects(c.create(key), e => e instanceof OutcomeUnknown && e.reference === key)
  }
  const c = await connect([listed, read])
  await assert.rejects(c.recover(key, { size: 'micro' }), e => e instanceof OutcomeUnknown && e.kind === 'profile mismatch')
  assert.equal(calls().filter(row => row.name === 'create_cell').length, 2)
})

test('lease expiry during queue wait and oversized escaped JSON do not touch stdin', async t => {
  const { connect, calls } = fixture(t)
  const client = await connect([empty, read])
  const first = client.listCells()
  const pending = client.exec(live, 'true', { commandId: 'run' })
  const clock = t.mock.method(Date, 'now', () => live.expires_at * 1000)
  await Promise.all([first, assert.rejects(pending, /lease/)])
  clock.mock.restore()
  await assert.rejects(client.upload(live, 'data', '\x01'.repeat(16384), { commandId: 'run' }), /72 KiB/)
  assert.deepEqual(await client.status(id), live)
  assert.deepEqual(calls().map(r => r.name), ['list_cells', 'sandbox_status'])
})

test('command IDs are unique per Cell across concurrent calls and generations', async t => {
  const { connect, calls } = fixture(t)
  const success = step('exec_cell', { exit_code: 0, untrusted_output: '', truncated: false })
  const client = await connect([success, success])
  const options = { commandId: commandId() }
  const one = client.exec(live, 'true', options)
  const two = assert.rejects(client.exec(live, 'true', options), TypeError)
  await Promise.all([one, two])
  await assert.rejects(client.upload({ ...live, generation: 2 }, 'file', 'x', options), TypeError)
  await client.exec({ ...live, id: 'c-' + '2'.repeat(32) }, 'true', options)
  assert.equal(calls().length, 2)
})

test('immediate close sends nothing, repeated close reaps an unresponsive peer', { timeout: 6000 }, async t => {
  const { connect, calls } = fixture(t)
  const client = await connect()
  const neverSent = assert.rejects(client.delete(live), e => e instanceof CellsError && !(e instanceof OutcomeUnknown))
  await Promise.all([client.close(), neverSent])
  assert.deepEqual(calls(), [])
  const stubborn = await connect([step('exec_cell', {}, 'stubborn')])
  const pending = assert.rejects(stubborn.exec(live, 'true', { commandId: 'run' }), OutcomeUnknown)
  const end = Date.now() + 2000
  while (!calls().length && Date.now() < end) await delay(10)
  assert.deepEqual(calls().map(row => row.name), ['exec_cell'])
  await Promise.all([stubborn.close(), stubborn.close(), pending])
})
