// Keep checkpoints as strings, including their enrollment, across both SDKs.
import { cellId, check, fields, integer, matches, requestIdPattern } from './model.js'

export const tool = 'read_runner_events'
const max = Number.MAX_SAFE_INTEGER
const actions = ['create', 'run', 'exec', 'get', 'put', 'start', 'stop', 'delete']
const states = ['pending', 'ok', 'unconfirmed', 'refused']

export function position(feed, cursor) {
  check(matches(/^[a-f0-9]{32}[.](?:0|[1-9][0-9]{0,15})$/, cursor) && cursor.startsWith(feed + '.'), 'event cursor')
  const value = Number(cursor.slice(33))
  check(integer(value, 0, max), 'event cursor')
  return value
}

export function decode(raw, feed, after, limit) {
  fields(raw, ['cursor', 'events', 'more'])
  const { cursor, events, more } = raw
  check(Array.isArray(events) && events.length <= limit && typeof more === 'boolean')
  const end = after + events.length
  check(position(feed, cursor) === end && (!more || (events.length === limit && end < max)))
  for (const [index, row] of events.entries()) {
    fields(row, ['cursor', 'at', 'operation_id', 'action', 'state', 'cell_id'])
    const { action, state, cell_id: id } = row
    check(position(feed, row.cursor) === after + index + 1)
    check(integer(row.at, 1, max) && matches(requestIdPattern, row.operation_id))
    check(actions.includes(action) && states.includes(state))
    check(state !== 'refused' || !['exec', 'put', 'get'].includes(action))
    const launch = action === 'create' || action === 'run'
    if (launch && (state === 'pending' || state === 'refused')) check(id === null)
    else if (id === null) check(launch && state === 'unconfirmed')
    else check(matches(cellId, id))
    Object.freeze(row)
  }
  Object.freeze(events)
  return Object.freeze(raw)
}
