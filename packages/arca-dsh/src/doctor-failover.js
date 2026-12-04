import { createHash } from 'node:crypto'

export const doctorKey = (...parts) => createHash('sha256').update(JSON.stringify(parts)).digest('hex')

// All replicas bind to the same JetStream bucket. Publish with the expected
// subject revision so a stale replica cannot overwrite a newer checkpoint.
export function doctorCheckpoints(kv) {
  return {
    async read(key) {
      const entry = await kv.get(key)
      return entry?.operation === 'PUT'
        ? { revision: entry.revision, state: entry.json() }
        : { revision: 0, state: null }
    },
    async write(key, revision, state) {
      const bytes = new TextEncoder().encode(JSON.stringify(state))
      try {
        await (revision ? kv.update(key, bytes, revision) : kv.create(key, bytes))
        return true
      } catch (error) {
        if ([10071, 10164].includes(error.code)) return false
        throw error
      }
    },
  }
}

export async function changeCheckpoint(store, key, change, signal) {
  for (let attempt = 0; attempt < 8; attempt++) {
    signal.throwIfAborted()
    const { revision, state } = await store.read(key)
    const next = change(state)
    if (next === state) return state
    signal.throwIfAborted()
    if (await store.write(key, revision, next)) return next
  }
  throw new Error('Doctor checkpoint contention')
}
