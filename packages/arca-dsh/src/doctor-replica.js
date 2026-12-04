// A host plugin for the cloud-doctor DSH profile, mounted only on fleet replicas.
import { timingSafeEqual } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { createChiefChat } from './doctor-chief.js'
import { createCloudDoctor, doctorCloudApi, doctorErrorResponse } from './doctor-cloud.js'
import { doctorCheckpoints } from './doctor-failover.js'
import { doctorCopy as copy } from './doctor-tools.js'

const prompt = readFileSync(new URL('../profile/prompt.md', import.meta.url), 'utf8')
const MAX_BODY = 24 * 1024
const MAX_CHIEF_BODY = 64 * 1024
const CHIEF_PATH = '/v1/chief/chat'
const headers = { 'cache-control': 'no-store' }
const unavailable = () => doctorErrorResponse(503, 'replica_unavailable', copy.replicaUnavailable)

function authorized(value, secret) {
  if (!secret) return false
  const sent = Buffer.from(value ?? '')
  const expected = Buffer.from('Bearer ' + secret)
  return sent.length === expected.length && timingSafeEqual(sent, expected)
}

async function requestBody(req, limit) {
  const chunks = []
  let size = 0
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length
    if (size > limit) return null
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

export function replicaHandler(doctor, { check, secret, chief }) {
  return async request => {
    if (!authorized(request.headers.get('authorization'), secret)) {
      return doctorErrorResponse(401, 'fleet_unauthorized', copy.fleetUnauthorized)
    }
    const { pathname } = new URL(request.url)
    if (request.method === 'GET' && pathname === '/health') {
      const ok = await check()
      return ok ? new Response(null, { status: 204, headers }) : unavailable()
    }
    if (pathname === CHIEF_PATH || pathname === '/v1/doctor/voice') {
      if (request.method !== 'POST') return doctorErrorResponse(405, 'method_not_allowed', copy.methodNotAllowed)
      if (pathname === CHIEF_PATH) return chief ? chief(request) : unavailable()
      return doctorErrorResponse(501, 'voice_unsupported', copy.voiceUnsupported, headers)
    }
    return doctor(request)
  }
}

async function writeReply(res, answer, headers = {}) {
  res.writeHead(answer.status, { ...Object.fromEntries(answer.headers), ...headers })
  res.flushHeaders()
  if (answer.body) await pipeline(Readable.fromWeb(answer.body), res)
  else res.end()
}

function serve(handler, host, port) {
  const server = createServer(async (req, res) => {
    const abort = new AbortController()
    res.once('close', () => abort.abort())
    try {
      if (!req.url?.startsWith('/') || req.url.startsWith('//')) {
        return await writeReply(res, doctorErrorResponse(400, 'invalid_request', copy.invalidRequest))
      }
      const url = new URL('http://doctor.example.test' + req.url)
      const limit = url.pathname === CHIEF_PATH ? MAX_CHIEF_BODY : MAX_BODY
      const body = req.method === 'POST' ? await requestBody(req, limit) : undefined
      if (body === null) {
        return await writeReply(res, doctorErrorResponse(413, 'request_too_large', copy.requestTooLarge), { connection: 'close' })
      }
      const request = new Request(url, {
        method: req.method, headers: req.headers, body, signal: abort.signal,
      })
      await writeReply(res, await handler(request))
    } catch {
      if (res.headersSent) res.destroy()
      else await writeReply(res, unavailable()).catch(() => res.destroy())
    }
  })
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, host, () => {
      server.off('error', reject)
      resolve(server)
    })
  })
}

function httpsOrigin(value, name) {
  const url = new URL(value)
  if (url.protocol !== 'https:' || url.origin !== value) throw new Error('Invalid ' + name)
  return url.origin
}

function routerOrigin(value) {
  if (value === undefined || value === '') return null
  try {
    return httpsOrigin(value, 'DOCTOR_ROUTER_ORIGIN')
  } catch (error) {
    if (error.code !== 'ERR_INVALID_URL') throw error
    throw new Error('Invalid DOCTOR_ROUTER_ORIGIN')
  }
}

function config(env) {
  const required = [
    'DOCTOR_NATS_SERVERS', 'DOCTOR_NATS_CREDS', 'DOCTOR_REPLICA_ID',
    'DOCTOR_FLEET_TOKEN', 'DOCTOR_ARCA_ORIGIN', 'DOCTOR_ISSUER', 'DOCTOR_PROVIDER', 'DOCTOR_MODEL',
  ]
  for (const key of required) if (!env[key]) throw new Error('Cloud Doctor requires ' + key)
  const port = Number(env.DOCTOR_PORT ?? 8788)
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid DOCTOR_PORT')
  const chiefTimeoutMs = Number(env.DOCTOR_CHIEF_TIMEOUT_MS ?? 30_000)
  if (!Number.isInteger(chiefTimeoutMs) || chiefTimeoutMs < 1000 || chiefTimeoutMs > 120_000) {
    throw new Error('Invalid DOCTOR_CHIEF_TIMEOUT_MS')
  }
  return {
    port, host: env.DOCTOR_HOST ?? '127.0.0.1',
    servers: env.DOCTOR_NATS_SERVERS.split(','),
    credentials: readFileSync(env.DOCTOR_NATS_CREDS),
    bucket: env.DOCTOR_NATS_BUCKET ?? 'CLOUD_DOCTOR',
    replica: env.DOCTOR_REPLICA_ID, secret: env.DOCTOR_FLEET_TOKEN,
    router: routerOrigin(env.DOCTOR_ROUTER_ORIGIN),
    arca: httpsOrigin(env.DOCTOR_ARCA_ORIGIN, 'DOCTOR_ARCA_ORIGIN'),
    issuer: env.DOCTOR_ISSUER,
    provider: env.DOCTOR_PROVIDER, model: env.DOCTOR_MODEL,
    chiefTimeoutMs,
    deployIdleMs: env.DOCTOR_DEPLOY_IDLE_MS === undefined ? undefined : Number(env.DOCTOR_DEPLOY_IDLE_MS),
  }
}

export async function startDoctorReplica(ctx, { Kvm, connect, credsAuthenticator }) {
  const settings = config(process.env)
  const { provider, model } = settings
  await ctx.llm.resolveModelInfo(provider, model)
  const connection = await connect({
    servers: settings.servers, authenticator: credsAuthenticator(settings.credentials),
    timeout: 2000, maxReconnectAttempts: -1,
  })
  let server
  let timer
  const stop = new AbortController()
  const dispose = async () => {
    stop.abort()
    clearTimeout(timer)
    server?.close()
    server?.closeAllConnections()
    await connection.close()
  }
  try {
    ctx.effect(() => dispose)
    const kv = await new Kvm(connection).open(settings.bucket, { allow_direct: false, timeout: 1200 })
    await kv.status()
    const check = async () => {
      if (stop.signal.aborted || connection.isClosed()) return false
      try {
        await kv.get('replica-health')
        return true
      } catch { return false }
    }
    const classify = async (message, sessionId, signal) => {
      let topic = ''
      try {
        for await (const unit of ctx.llm.stream({
          provider, model, sessionId, system: prompt, tools: [], maxTokens: 32,
          messages: [{ role: 'user', content: [{ type: 'text', text: message }] }],
          signal: AbortSignal.any([signal, AbortSignal.timeout(6000)]),
        })) {
          if (unit.type === 'block-end' && unit.block.type === 'text') topic += unit.block.text
          if (unit.type === 'finish' && unit.reason.kind === 'stop') return topic.trim().toLowerCase()
        }
      } catch {
        signal.throwIfAborted()
      }
      return ''
    }
    const doctor = createCloudDoctor({
      store: doctorCheckpoints(kv), cloudApi: doctorCloudApi(settings.arca), issuer: settings.issuer, classify,
      deployIdleMs: settings.deployIdleMs,
    })
    const complete = async ({ sessionId, system, messages, maxTokens, signal }) => {
      const streamSignal = AbortSignal.any([signal, stop.signal, AbortSignal.timeout(settings.chiefTimeoutMs)])
      let text = ''
      let finishReason
      try {
        for await (const unit of ctx.llm.stream({
          provider, model, sessionId, system, tools: [], maxTokens, messages, signal: streamSignal,
        })) {
          if (unit.type === 'block-end' && unit.block.type === 'text') text += unit.block.text
          if (unit.type === 'finish') finishReason = unit.reason?.kind
        }
        streamSignal.throwIfAborted()
        return { text, finishReason }
      } catch {
        signal.throwIfAborted()
        return null
      }
    }
    const chief = createChiefChat({ complete })
    server = await serve(replicaHandler(doctor, { check, secret: settings.secret, chief }), settings.host, settings.port)
    if (stop.signal.aborted) {
      await dispose()
      return
    }
    const beat = async () => {
      try {
        const healthy = await check()
        if (stop.signal.aborted) return
        await fetch(settings.router + '/internal/heartbeat', {
          method: 'POST', redirect: 'error',
          headers: { authorization: 'Bearer ' + settings.secret, 'content-type': 'application/json' },
          body: JSON.stringify({ id: settings.replica, healthy }),
          signal: AbortSignal.any([stop.signal, AbortSignal.timeout(1200)]),
        })
      } catch {
        // The voter expires a missed lease. The next beat re-registers a healthy replica.
      } finally {
        if (!stop.signal.aborted) timer = setTimeout(beat, 1000)
      }
    }
    if (settings.router) void beat()
  } catch (error) {
    await dispose()
    throw error
  }
}
