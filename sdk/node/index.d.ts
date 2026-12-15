/** A self-hosted runner accessed through one local cells-mcp process. */
export interface Config {
  executable: string
  address: string
  runner: string
  credentials: string
  journal: string
  /** Operator-enrolled runner feed. Requires the events build. */
  eventFeedId?: string
  /** Per RPC. Defaults to 180000. */
  timeoutMs?: number
}

export type Size = 'nano' | 'micro'
export type Image = 'ubuntu' | 'busybox'
export type Arch = 'amd64' | 'arm64'
export interface Profile { size?: Size; image?: Image; ttl?: number }
export interface Launch extends Profile { arch?: Arch }
export interface Resources {
  readonly vcpu: 1
  readonly memory_mib: 512 | 640 | 768 | 896 | 1024
  readonly disk_gib: 1 | 2 | 3 | 4
}
export interface Cell {
  readonly id: string
  readonly state: 'running' | 'stopped'
  readonly generation: number
  readonly image: 'ubuntu:24.04' | 'busybox'
  readonly network: 'none' | 'internet' | 'project'
  /** Unix expiry in seconds. A restart preserves this value. */
  readonly expires_at: number
  readonly max_run_seconds: number
  readonly resources: Resources
}
export interface Assignment { readonly id: string; readonly name: string }
export interface RunnerEvent {
  readonly cursor: string
  readonly at: number
  /** Groups observations in this feed only. */
  readonly operation_id: string
  readonly action: 'run' | 'create' | 'exec' | 'get' | 'put' | 'start' | 'stop' | 'delete'
  readonly state: 'pending' | 'ok' | 'unconfirmed' | 'refused'
  readonly cell_id: string | null
}
export interface EventPage {
  readonly cursor: string
  readonly events: readonly RunnerEvent[]
  readonly more: boolean
}
export interface EventQuery { after?: string; limit?: number }
export interface Subscription extends EventQuery { maxPages?: number; waitSeconds?: number }
export interface Assessment {
  readonly decision: 'fits' | 'blocked' | 'unknown'
  readonly reasons: readonly string[]
}
export interface Output {
  readonly exit_code: number
  readonly untrusted_output: string
  readonly truncated: boolean
}
export interface Upload { readonly bytes: number; readonly sha256: string }
export interface Download { readonly untrusted_text: string; readonly sha256: string }
export interface Deletion {
  readonly cell_id: string
  readonly disk_removed: true
  readonly unit_removed: true
}

/** A saved string is valid input. Generated IDs for different operations are distinct types. */
declare const usage: unique symbol
export type RequestId = string & { readonly [usage]?: 'launch' }
export type CommandId = string & { readonly [usage]?: 'command' }
export function requestId(): RequestId
export function commandId(): CommandId
export class CellsError extends Error {
  constructor(operation: string, kind: string, reference?: string)
  readonly operation: string
  readonly kind: string
  readonly reference: string | undefined
}
/** A change may already have happened. Do not repeat it. */
export class OutcomeUnknown extends CellsError {}

export class Client {
  private constructor()
  static connect(config: Config): Promise<Client>
  /** Close the launcher. Leased Cells keep running. */
  close(): Promise<void>
  /** Ordinary AMD64 placement, advisory only. */
  preview(options?: Profile): Promise<Assessment>
  listCells(requestId?: RequestId): Promise<readonly Assignment[]>
  readEvents(options?: EventQuery): Promise<EventPage>
  /** Pull nonempty pages on demand. Save the cursor after processing each page. */
  subscribeEvents(options?: Subscription): AsyncIterableIterator<EventPage>
  status(cellId: string): Promise<Cell>
  /** Read the current Cell for a saved launch key. Never issues a launch. */
  recover(requestId: RequestId, options?: Profile): Promise<Cell>
  /** Launch an isolated Cell, using an ID saved by the caller. */
  create(requestId: RequestId, options?: Launch): Promise<Cell>
  exec(cell: Cell, command: string, options: { commandId: CommandId }): Promise<Output>
  upload(cell: Cell, name: string, data: string, options: { commandId: CommandId }): Promise<Upload>
  download(cell: Cell, name: string): Promise<Download>
  stop(cell: Cell): Promise<Cell>
  start(cell: Cell): Promise<Cell>
  delete(cell: Cell): Promise<Deletion>
}
