import { randomBytes } from 'node:crypto'
import { setTimeout as sleep } from 'node:timers/promises'
import { changeCheckpoint, doctorKey } from './doctor-failover.js'
import { doctorCopy as copy, FAMILY, errorRecoveryCard, familyMenuCard, installProgressCard, openProductCard } from './doctor-tools.js'

const MAX_CHAT_TURNS = 24
const MAX_ACTION_TURNS = 8
const TURN_LIFETIME_MS = 30 * 60 * 1000
const MAX_CARDS = 32
const validSession = value => typeof value === 'string' && /^[a-zA-Z0-9_.~=-]{1,4096}$/.test(value)
const token = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(value)
const frame = (event, data) => ({ event, data })
const text = value => frame('text', { text: value })
const card = spec => frame('card', spec)
const done = frame('done', {})
const followup = new Map([['work', copy.followupWork], ['routine', copy.followupRoutine], ['team', copy.followupTeam]])
const products = new Map(FAMILY.slice(1).map(name => [name.toLowerCase(), name]))
const stepCopy = new Map([
  ['room', copy.stepRoom], ['address', copy.stepAddress], ['install', copy.stepInstall],
  ['account', copy.stepAccount], ['verify', copy.installChecking],
  ['signature', copy.stepSignature], ['answers', copy.stepAnswers],
])
const stages = [copy.installStarting, copy.stepInstall, copy.stepAccount, copy.installChecking]

class DoctorError extends Error {
  constructor(status, code, message, transient = false) {
    super(message)
    this.status = status
    this.code = code
    this.transient = transient
  }
}

const unavailable = (transient = true) => new DoctorError(503, 'cloud_unavailable', copy.cloudUnavailable, transient)
const sessionRequired = () => new DoctorError(401, 'session_required', copy.sessionRequired)
const notFound = () => new DoctorError(404, 'not_found', copy.notFound)

function requireSession(session) {
  if (!validSession(session)) throw sessionRequired()
}
const authorizedId = value => {
  if (!token(value)) throw unavailable(false)
  return value
}

function identify(request, issuer) {
  const subject = request.headers.get('x-doctor-subject')
  const invite = request.headers.get('x-doctor-invite')
  if (request.headers.get('x-doctor-issuer') !== issuer || !token(invite)
    || !subject || subject.length > 256) throw sessionRequired()
  return {
    key: doctorKey('thread-v1', issuer, subject, invite), invite,
    name: request.headers.get('x-doctor-name'),
    session: request.headers.get('x-doctor-session'),
  }
}

function claimName(value) {
  try { return displayName(decodeURIComponent(value ?? '')) } catch { return '' }
}

function displayName(value) {
  return typeof value === 'string'
    ? value.replace(/[\p{Cc}\p{Cf}<>]/gu, '').trim().slice(0, 160)
    : ''
}

// The proxy resolves the ID claims and bound Arca session before forwarding.
// Never put the session, invite code, raw upstream payloads or model output in a checkpoint.
export function doctorCloudApi(origin, fetcher = fetch) {
  return ({ session }, signal) => async (path, options = {}) => {
    const headers = new Headers({ accept: options.stream ? 'text/event-stream' : 'application/json' })
    if (session) {
      requireSession(session)
      headers.set('cookie', '__Host-arca_session=' + session)
    }
    if (options.body) {
      requireSession(session)
      headers.set('content-type', 'application/json')
      headers.set('origin', origin)
    }
    if (options.key) headers.set('idempotency-key', options.key)
    const deadline = new AbortController()
    const timeout = setTimeout(() => deadline.abort(), 5000)
    try {
      const result = await fetcher(origin + path, {
        headers, redirect: 'error', signal: AbortSignal.any([signal, deadline.signal]),
        ...(options.body ? { method: 'POST', body: JSON.stringify(options.body) } : {}),
      })
      if (result.status === 401 || result.status === 403) throw sessionRequired()
      if (!result.ok) {
        if (result.status >= 400 && result.status < 500 && ![408, 425, 429].includes(result.status)) {
          throw new DoctorError(result.status, 'arca_rejected', copy.cloudUnavailable)
        }
        throw unavailable()
      }
      if (options.stream) {
        if (!result.headers.get('content-type')?.startsWith('text/event-stream') || !result.body) throw unavailable(false)
        return result.body
      }
      return await result.json()
    } catch (error) {
      if (error instanceof DoctorError) throw error
      throw unavailable(!(error instanceof SyntaxError))
    } finally {
      clearTimeout(timeout)
    }
  }
}

// The Arca stream opens with a snapshot on every connection. Keep only a
// bounded frame in memory and use its typed state, never its prose or links.
async function* deployUpdates(cloud, { projectId, deployId }, signal, idleMs) {
  const stream = await cloud('/v1/projects/' + projectId + '/deploys/' + deployId + '/stream', { stream: true })
  const decoder = new TextDecoder()
  const reader = stream.getReader()
  const cancel = () => { void reader.cancel().catch(() => {}) }
  signal.addEventListener('abort', cancel, { once: true })
  if (signal.aborted) cancel()
  let buffer = ''
  try {
    while (true) {
      let deadline
      const idle = new Promise((_, reject) => { deadline = setTimeout(() => reject(unavailable()), idleMs) })
      const { value, done: closed } = await Promise.race([reader.read(), idle])
        .catch(() => { throw unavailable() })
        .finally(() => clearTimeout(deadline))
      if (closed) break
      buffer += decoder.decode(value, { stream: true })
      let end
      while ((end = /\r?\n\r?\n/.exec(buffer)) !== null) {
        if (end.index > 65536) throw unavailable(false)
        const lines = buffer.slice(0, end.index).split(/\r?\n/)
        buffer = buffer.slice(end.index + end[0].length)
        const event = lines.find(line => line.startsWith('event:'))?.slice(6).trim()
        if (!['progress', 'failed', 'ready'].includes(event)) continue
        const data = JSON.parse(lines.filter(line => line.startsWith('data:'))
          .map(line => line.slice(5).replace(/^ /, '')).join('\n'))
        if (!data || typeof data !== 'object' || Array.isArray(data)) throw unavailable(false)
        yield { event, data }
        if (event !== 'progress') return
      }
      if (buffer.length > 65536) throw unavailable(false)
    }
  } finally {
    signal.removeEventListener('abort', cancel)
    cancel()
    reader.releaseLock()
  }
}

// A caller that omits turnId gets a fresh one; a provided turnId must be valid.
// Only the body's own fields count, so an inherited property never stands in for one.
function turnInput(body) {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) throw new DoctorError(400, 'invalid_turn', copy.invalidTurn)
  const own = (name, fallback) => Object.hasOwn(body, name) ? body[name] : fallback
  const turnId = Object.hasOwn(body, 'turnId') ? body.turnId : 'turn-' + randomBytes(16).toString('hex')
  const action = own('action', 'chat')
  const product = own('product')
  const message = own('message')
  if (!token(turnId) || !['chat', 'install', 'retry', 'notify'].includes(action)
    || (message !== undefined && (typeof message !== 'string' || message.length > 4000))
    || (action === 'notify' ? !products.has(product) : product !== undefined)
    || (action !== 'chat' && message !== undefined)) throw new DoctorError(400, 'invalid_turn', copy.invalidTurn)
  const input = message?.toWellFormed().replace(/\p{Cc}/gu, letter => letter === '\n' || letter === '\t' ? letter : '').trim() ?? ''
  return { id: turnId, action, message: input, ...(product ? { product } : {}) }
}

function editTurn(state, id, events, install = state.install, snapshot) {
  return {
    install,
    turns: state.turns.map(turn => turn.id === id
      ? { ...turn, events: [...turn.events, ...events], ...(snapshot ? { snapshot } : {}) }
      : turn),
  }
}

function stageCopy(step) {
  if (stepCopy.has(step)) return stepCopy.get(step)
  if (typeof step === 'string' && /^(make|download)(-|$)/.test(step)) return copy.stepMakeApp
  if (typeof step === 'string' && /^start(-|$)/.test(step)) return copy.stepStart
  return copy.installWorking
}

function progress(update, previous) {
  const stage = update.stage
  if (!Number.isInteger(stage) || stage < 1 || stage > stages.length) throw unavailable(false)
  if (stage < previous?.stage) return previous
  const spec = update.card
  const meter = spec?.elements?.[spec.root]?.props?.progress
  const raw = Number.isFinite(meter) ? Math.floor(meter) : (stage - 1) * 25
  return {
    stage,
    progress: Math.max(previous?.progress ?? 0, Math.min(99, raw)),
    status: typeof update.step === 'string' ? stageCopy(update.step) : stages[stage - 1],
  }
}

// Only a user action can start a deployment or opt in to a notification. The
// model chooses one of the fixed interview questions and never calls a write API.
async function interview(state, turn, identity, cloud, classify, signal) {
  const answers = state.turns.filter(other => other !== turn && other.action === 'chat' && other.message)
  if (!turn.message && !answers.length) {
    let name = claimName(identity.name)
    if (!name) {
      try {
        const invite = await cloud('/v1/invites/' + identity.invite)
        if (invite?.status === 'valid' || invite?.valid === true) name = displayName(invite.inviteeName ?? invite.nameHint)
      } catch {
        signal.throwIfAborted()
      }
    }
    return [text(name ? copy.greeting.replace('{name}', () => name) : copy.greetingWithoutName)]
  }
  if (turn.message && !answers.length) {
    const topic = await classify(turn.message, identity.key, signal)
    return [text(followup.get(topic) ?? copy.followup)]
  }
  return [text(answers.length === 1 && turn.message ? copy.familyIntro : copy.familyAgain), card(familyMenuCard())]
}

async function beginDeploy(install, identity, cloud) {
  // If signup already started Automagik, join its durable deployment.
  if (install.phase === 'welcome') {
    const welcome = await cloud('/v1/welcome?code=' + identity.invite)
    if (welcome.authenticated !== true) throw sessionRequired()
    if (welcome.deployment) {
      return {
        ...install, phase: 'watch', projectId: authorizedId(welcome.deployment.projectId),
        deployId: authorizedId(welcome.deployment.deployId),
      }
    }
    return { ...install, phase: 'project' }
  }
  if (install.phase === 'project') {
    const { templates } = await cloud('/v1/templates')
    const template = Array.isArray(templates) && templates.find(item =>
      item?.product === 'automagik' || item?.id === 'automagik')
    if (!token(template?.id)) throw new DoctorError(409, 'install_unavailable', copy.installUnavailable)
    return { ...install, phase: 'create-project', templateId: template.id }
  }
  if (install.phase === 'create-project') {
    const project = await cloud('/v1/projects', {
      key: doctorKey(identity.key, 'project'), body: { inviteCode: identity.invite, templateId: authorizedId(install.templateId) },
    })
    return { ...install, phase: 'deploy', projectId: authorizedId(project.id) }
  }
  if (install.phase !== 'deploy') throw unavailable(false)
  const projectId = authorizedId(install.projectId)
  const retryOf = install.retryOf === undefined ? undefined : authorizedId(install.retryOf)
  const deploy = await cloud('/v1/projects/' + projectId + '/deploys', {
    key: doctorKey(identity.key, 'deploy', retryOf ?? 'first'),
    body: retryOf ? { retryOf } : {},
  })
  return { ...install, phase: 'watch', deployId: authorizedId(deploy.id) }
}

async function processTurn(state, turn, identity, cloud, classify, signal) {
  if (turn.action === 'chat') {
    const reply = await interview(state, turn, identity, cloud, classify, signal)
    return editTurn(state, turn.id, [...reply, done])
  }
  requireSession(identity.session)
  if (turn.action === 'notify') {
    if (!products.has(turn.product)) throw unavailable(false)
    const ack = await cloud('/v1/family/' + turn.product + '/notify', { body: { inviteCode: identity.invite } })
    if (ack?.subscribed !== true) throw unavailable(false)
    return editTurn(state, turn.id, [
      text(copy.notified.replace('{product}', products.get(turn.product))), done,
    ])
  }
  if (turn.action !== 'install' && turn.action !== 'retry') throw unavailable(false)
  const install = state.install
  if (install?.phase === 'ready' && install.url) return editTurn(state, turn.id, [...readyEvents(install), done])
  const isRetry = turn.action === 'retry'
  if (isRetry && !install) return editTurn(state, turn.id, [card(errorRecoveryCard(false)), done])
  if (!isRetry && install?.phase === 'failed') {
    return editTurn(state, turn.id, [card(errorRecoveryCard(install.chargedCredits === 0)), done])
  }
  let next = install ?? await beginDeploy({ phase: 'welcome' }, identity, cloud)
  if (install?.phase === 'ready' || (install?.phase === 'failed' && install.chargedCredits !== 0)) {
    next = { ...install, phase: 'watch' }
  } else if (install?.phase === 'failed') {
    next = { phase: 'deploy', projectId: install.projectId, retryOf: install.deployId }
  }
  return editTurn(state, turn.id, next.phase === 'watch'
    ? [frame('deployment', { projectId: next.projectId, deployId: next.deployId })]
    : [card(installProgressCard(0, copy.installStarting))], next)
}

function readyEvents({ projectId, deployId, url }) {
  return [frame('ready', { projectId, deployId, url }), card(openProductCard())]
}

function workspaceUrl(value) {
  const url = typeof value === 'string' && value.length <= 2048 ? URL.parse(value) : null
  if (!url || url.protocol !== 'https:' || url.username || url.password) throw unavailable(false)
  return url.href
}

async function advanceInstall(state, turn, identity, cloud, progressFromCloud) {
  requireSession(identity.session)
  const install = state.install
  if (!install) throw unavailable(false)
  if (install.phase !== 'watch') {
    const next = await beginDeploy(install, identity, cloud)
    return editTurn(state, turn.id, next.phase === 'watch'
      ? [frame('deployment', { projectId: next.projectId, deployId: next.deployId })] : [], next)
  }
  authorizedId(install.projectId)
  authorizedId(install.deployId)
  const { event, data } = await progressFromCloud(install)
  if (event === 'failed') {
    const zero = data.chargedCredits === 0
    return editTurn(state, turn.id, [
      frame('failed', { projectId: install.projectId, deployId: install.deployId, ...(zero ? { chargedCredits: 0 } : {}) }),
      card(errorRecoveryCard(zero)), done,
    ], { ...install, phase: 'failed', chargedCredits: zero ? 0 : null })
  }
  const cards = turn.events.filter(item => item.event === 'card').length
  if (event === 'ready') {
    const ready = { ...install, phase: 'ready', url: workspaceUrl(data.url) }
    // Older in-flight turns may already have 31 cards. Keep their Open button.
    const progressCard = cards < MAX_CARDS - 1 ? [card(installProgressCard(100, copy.installReady))] : []
    return editTurn(state, turn.id, [...progressCard, ...readyEvents(ready), done], ready)
  }
  // Reserve space for the two ready cards even if Arca keeps updating progress.
  if (cards >= MAX_CARDS - 2) return state
  const snapshot = progress(data, turn.snapshot)
  if (snapshot.progress === turn.snapshot?.progress && snapshot.status === turn.snapshot.status) return state
  return editTurn(state, turn.id, [card(installProgressCard(snapshot.progress, snapshot.status))], install, snapshot)
}

const finished = turn => turn.events.at(-1)?.event === 'done'
const headers = { 'cache-control': 'private, no-store' }

export function doctorErrorResponse(status, error, message) {
  return Response.json({ error, message }, { status, headers })
}

export function createCloudDoctor({
  store, cloudApi, issuer, classify = async () => '', pollMs = 1000, deployIdleMs = 30_000,
}) {
  if (!Number.isInteger(deployIdleMs) || deployIdleMs < 1 || deployIdleMs > 2_147_483_647) {
    throw new Error('Invalid Doctor deploy idle timeout')
  }
  return async function doctor(request) {
    try {
      const { pathname, searchParams } = new URL(request.url)
      const identity = identify(request, issuer)
      const { key } = identity
      if (request.method === 'POST' && pathname === '/v1/doctor/message') {
        const input = turnInput(await request.json().catch(() => null))
        if (input.action !== 'chat') requireSession(identity.session)
        await changeCheckpoint(store, key, current => {
          let state = current ?? { turns: [], install: null }
          const prior = state.turns.find(turn => turn.id === input.id)
          if (prior) {
            if (prior.action !== input.action || prior.message !== input.message || prior.product !== input.product) {
              throw new DoctorError(409, 'turn_conflict', copy.turnConflict)
            }
            return state
          }
          const chat = input.action === 'chat'
          const count = state.turns.filter(turn => (turn.action === 'chat') === chat).length
          if (count >= (chat ? MAX_CHAT_TURNS : MAX_ACTION_TURNS)) {
            throw new DoctorError(409, 'thread_full', copy.threadFull)
          }
          const pending = state.turns.find(turn => !finished(turn))
          const now = Date.now()
          if (pending) {
            if (pending.expiresAt > now) throw new DoctorError(409, 'turn_pending', copy.turnPending)
            state = editTurn(state, pending.id, [text(copy.turnExpired), done])
          }
          return { ...state, turns: [...state.turns, { ...input, events: [], expiresAt: now + TURN_LIFETIME_MS }] }
        }, request.signal)
        return Response.json({ turnId: input.id }, { headers })
      }
      if (request.method !== 'GET') throw new DoctorError(405, 'method_not_allowed', copy.methodNotAllowed)
      if (!['/v1/doctor/history', '/v1/doctor/stream'].includes(pathname)) throw notFound()
      const { state } = await store.read(key)
      if (pathname === '/v1/doctor/history') return Response.json({ turns: state?.turns ?? [] }, { headers })
      const id = searchParams.get('turn')
      const turn = state?.turns.find(item => item.id === id)
      if (!turn) throw notFound()
      const last = request.headers.get('last-event-id') ?? '0'
      if (!/^\d{1,8}$/.test(last) || Number(last) > turn.events.length) throw new DoctorError(400, 'invalid_cursor', copy.invalidCursor)
      return streamTurn({ store, identity, id, turn, last: Number(last), request, cloudApi, classify, pollMs, deployIdleMs })
    } catch (error) {
      const failure = error instanceof DoctorError ? error : unavailable()
      return doctorErrorResponse(failure.status, failure.code, failure.message)
    }
  }
}

function streamTurn({ store, identity, id, turn, last, request, cloudApi, classify, pollMs, deployIdleMs }) {
  const controller = new AbortController()
  const signal = AbortSignal.any([request.signal, controller.signal])
  const expiresAt = turn.expiresAt ?? Date.now() + TURN_LIFETIME_MS
  let cloud, updates, terminal
  const progressFromCloud = async install => {
    if (terminal) return terminal
    updates ??= deployUpdates(cloud, install, signal, deployIdleMs)
    const { done: closed, value } = await updates.next()
    if (closed) throw unavailable()
    if (value.event !== 'progress') terminal = value
    return value
  }
  const encoder = new TextEncoder()
  const stream = new ReadableStream({
    async start(output) {
      const emit = value => output.enqueue(encoder.encode(value))
      let cursor = last
      let current = turn
      let heartbeat
      try {
        emit(': Doctor\n\n')
        heartbeat = setInterval(() => {
          if (!signal.aborted && output.desiredSize > 0) emit(': Doctor\n\n')
        }, 5000)
        while (!signal.aborted) {
          for (const { event, data } of current.events.slice(cursor)) {
            emit(`id: ${++cursor}\nevent: ${event}\ndata: ${JSON.stringify(data)}\n\n`)
          }
          if (finished(current)) break
          const { revision, state } = await store.read(identity.key)
          const saved = state.turns.find(item => item.id === id)
          if (!saved) throw notFound()
          if (saved.events.length > current.events.length) {
            current = saved
            continue
          }
          let next
          try {
            if (Date.now() >= expiresAt) throw new DoctorError(409, 'turn_expired', copy.turnExpired)
            cloud ??= cloudApi(identity, signal)
            next = saved.events.length
              ? await advanceInstall(state, saved, identity, cloud, progressFromCloud)
              : await processTurn(state, saved, identity, cloud, classify, signal)
          } catch (error) {
            signal.throwIfAborted()
            if (error instanceof DoctorError && error.transient) throw error
            const message = error instanceof DoctorError ? error.message : copy.cloudUnavailable
            next = editTurn(state, saved.id, [text(message), done])
          }
          signal.throwIfAborted()
          if (next !== state && await store.write(identity.key, revision, next)) {
            current = next.turns.find(item => item.id === id)
          } else {
            await sleep(pollMs, undefined, { signal })
          }
        }
        if (!controller.signal.aborted) output.close()
      } catch (error) {
        if (!signal.aborted) {
          // The event has no sequence number. A reconnect replays the last
          // committed event and retries transient upstream failures.
          emit(`event: error\ndata: ${JSON.stringify({
            text: error instanceof DoctorError ? error.message : copy.cloudUnavailable,
          })}\n\n`)
          output.close()
        } else if (!controller.signal.aborted) {
          output.close()
        }
      } finally {
        clearInterval(heartbeat)
        controller.abort()
        await updates?.return()
      }
    },
    cancel() { controller.abort() },
  })
  return new Response(stream, {
    headers: { ...headers, 'content-type': 'text/event-stream; charset=utf-8', 'x-accel-buffering': 'no' },
  })
}
