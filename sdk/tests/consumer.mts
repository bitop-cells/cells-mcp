import { Client, CellsError, OutcomeUnknown, commandId, requestId, type Cell, type Config } from '@bitop/cells'

async function use(config: Config) {
  const api = await Client.connect(config)
  const id = requestId()
  try {
    const plan = await api.preview({ size: 'nano', ttl: 300 })
    if (plan.decision !== 'fits') return plan.reasons
    const first: Cell = await api.create(id, { arch: 'amd64' })
    await api.upload(first, 'hello.txt', 'hello', { commandId: commandId() })
    const data: string = (await api.download(first, 'hello.txt')).untrusted_text
    const result = await api.exec(first, 'cat /work/hello.txt', { commandId: commandId() })
    const newer = await api.start(await api.stop(first))
    const receipt = await api.delete(newer)
    const removed: true = receipt.disk_removed
    return { data, result, removed }
  } catch (e) {
    if (e instanceof OutcomeUnknown) {
      if (e.operation !== 'create_cell') throw e
      await api.close()
      const fresh = await Client.connect(config)
      try { return await fresh.recover(id, { size: 'nano', ttl: 300 }) }
      finally { await fresh.close() }
    }
    if (e instanceof CellsError) return e.kind
    throw e
  } finally {
    await api.close()
  }
}

async function read(api: Client, after: string): Promise<string> {
  const first = await api.readEvents({ after, limit: 4 })
  let cursor = first.cursor
  for await (const page of api.subscribeEvents({ after: cursor, maxPages: 2 })) {
    cursor = page.cursor
  }
  return cursor
}
void read

async function invalid(api: Client, cell: Cell) {
  // @ts-expect-error Positions are scoped strings.
  await api.readEvents({ after: 1 })
  // @ts-expect-error Callers cannot select a different runner.
  await api.subscribeEvents({ runner: 'other' }).next()
  // @ts-expect-error Launch requires a saved request ID.
  await api.create()
  // @ts-expect-error No implicit network expansion.
  await api.create(requestId(), { network: 'internet' })
  // @ts-expect-error Mutations require the observed generation.
  await api.stop(cell.id)
  // @ts-expect-error Commands require fresh labels.
  await api.exec(cell, 'true')
  // @ts-expect-error A launch ID is not a command label.
  await api.exec(cell, 'true', { commandId: requestId() })
  // @ts-expect-error A command label is not a launch ID.
  await api.create(commandId())
  // @ts-expect-error Observed state is read-only.
  cell.generation++
}
void use
void invalid
