import assert from 'node:assert/strict'
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { replicaHandler, startDoctorReplica } from '../replica.js'
import { createCloudDoctor, doctorCloudApi } from '../src/doctor-cloud.js'
import { doctorCheckpoints, doctorKey } from '../src/doctor-failover.js'
import { doctorCopy as copy } from '../src/doctor-tools.js'
import { scratch } from './fixtures.js'

const issuer = 'https://id.example.test'
const origin = 'https://arca.example.test'
const thread = doctorKey('thread-v1', issuer, 'convidada', 'invite-one')

function memoryKv() {
  let revision = 0
  const keys = new Map()
  const save = (key, bytes, expected) => {
    if ((keys.get(key)?.revision ?? 0) !== expected) {
      throw Object.assign(new Error('stale revision'), { code: 10071 })
    }
    const snapshot = JSON.parse(new TextDecoder().decode(bytes))
    keys.set(key, { operation: 'PUT', revision: ++revision, json: () => structuredClone(snapshot) })
  }
  return {
    get: async key => keys.get(key),
    create: async (key, bytes) => save(key, bytes, 0),
    update: async (key, bytes, expected) => save(key, bytes, expected),
    status: async () => ({}),
  }
}

function caller(send, { session, name } = {}) {
  const headers = {
    'x-doctor-issuer': issuer, 'x-doctor-subject': 'convidada', 'x-doctor-invite': 'invite-one',
    ...(session ? { 'x-doctor-session': session } : {}),
    ...(name ? { 'x-doctor-name': name } : {}),
  }
  return {
    submit: (turnId, input) => send('/v1/doctor/message', {
      method: 'POST', headers, body: JSON.stringify({ turnId, ...input }),
    }),
    send: (path, body) => send(path, { method: 'POST', headers, body }),
    stream: async (id, last = '0') => {
      const response = await send('/v1/doctor/stream?turn=' + id, {
        headers: { ...headers, 'last-event-id': last }, signal: AbortSignal.timeout(5000),
      })
      assert.equal(response.status, 200)
      return (await response.text()).split('\n\n').filter(chunk => chunk.includes('event: ')).map(chunk => {
        const field = name => chunk.split('\n').find(line => line.startsWith(name + ': '))?.slice(name.length + 2)
        return { id: field('id'), event: field('event'), data: JSON.parse(field('data')) }
      })
    },
  }
}

function setup({ cloud = () => { throw new Error('unexpected Arca request') }, ...options } = {}) {
  const kv = memoryKv()
  const store = doctorCheckpoints(kv)
  const doctor = createCloudDoctor({ store, issuer, cloudApi: doctorCloudApi(origin, cloud), pollMs: 1, ...options })
  return { store, client: identity => caller((path, init) => doctor(new Request(origin + path, init)), identity) }
}

async function assertError(response, status, error, message) {
  assert.equal(response.status, status)
  assert.match(response.headers.get('content-type'), /^application\/json/)
  assert.deepEqual(await response.json(), { error, message })
}

test('guest and malformed sessions cannot checkpoint install, retry or notify', async () => {
  const { client, store } = setup()
  const guest = client()
  for (const identity of [guest, client({ session: 'bad;cookie' })]) {
    for (const action of ['notify', 'install', 'retry']) {
      await assertError(await identity.submit(action, {
        action, ...(action === 'notify' ? { product: 'omni' } : {}),
      }), 401, 'session_required', copy.sessionRequired)
      assert.deepEqual(await store.read(thread), { revision: 0, state: null })
    }
  }
  assert.equal((await guest.submit('answer', { message: 'Quero ajuda.' })).status, 200)
  assert.equal((await guest.stream('answer')).at(-1).event, 'done')
})

test('an unavailable or claimed invite falls back to a nameless greeting', async () => {
  for (const failure of [404, 409, 410, 'transport']) {
    const { client } = setup({ cloud: url => {
      assert.equal(url, origin + '/v1/invites/invite-one')
      if (failure === 'transport') throw new TypeError('connection lost')
      return new Response(null, { status: failure })
    } })
    const guest = client()
    assert.equal((await guest.submit('hello')).status, 200)
    assert.deepEqual(await guest.stream('hello'), [
      { id: '1', event: 'text', data: { text: copy.greetingWithoutName } },
      { id: '2', event: 'done', data: {} },
    ])
    assert.equal((await guest.submit('answer', { message: 'Quero ajuda.' })).status, 200)
    assert.equal((await guest.stream('answer')).at(-1).event, 'done')
  }
})

test('an omitted turnId is minted, a provided one stays idempotent, and a malformed one is refused', async () => {
  const { client, store } = setup({ cloud: () => new Response(null, { status: 404 }) })
  const guest = client()
  const first = await guest.submit(undefined)
  assert.equal(first.status, 200)
  const { turnId } = await first.json()
  assert.match(turnId, /^turn-[0-9a-f]{32}$/)
  assert.deepEqual((await store.read(thread)).state.turns.map(turn => turn.id), [turnId])
  assert.deepEqual(await guest.stream(turnId), [
    { id: '1', event: 'text', data: { text: copy.greetingWithoutName } },
    { id: '2', event: 'done', data: {} },
  ])
  const again = await guest.submit(undefined)
  assert.equal(again.status, 200)
  assert.notEqual((await again.json()).turnId, turnId)
  assert.equal((await guest.stream((await store.read(thread)).state.turns[1].id)).at(-1).event, 'done')
  for (let round = 0; round < 2; round++) {
    const response = await guest.submit('explicit-turn', { message: 'Quero ajuda.' })
    assert.equal(response.status, 200)
    assert.deepEqual(await response.json(), { turnId: 'explicit-turn' })
  }
  assert.equal((await store.read(thread)).state.turns.filter(turn => turn.id === 'explicit-turn').length, 1)
  const before = await store.read(thread)
  for (const turnId of [null, '', 123, 'bad/id', 'x'.repeat(129)]) {
    await assertError(await guest.submit(turnId), 400, 'invalid_turn', copy.invalidTurn)
  }
  for (const body of ['null', '[]', '"turn"', 'not json']) {
    await assertError(await guest.send('/v1/doctor/message', body), 400, 'invalid_turn', copy.invalidTurn)
  }
  assert.deepEqual(await store.read(thread), before)
})

test('an omitted turnId ignores inherited properties and is minted fresh', async () => {
  const { client, store } = setup({ cloud: () => new Response(null, { status: 404 }) })
  const guest = client()
  // Inherited fields must not stand in for the body's own: a leaked action would need a session,
  // a leaked message would be refused, and a leaked turnId would be reused or refused.
  for (const turnId of ['inherited-turn', 'bad/id']) {
    const inherited = { turnId, action: 'install', message: 123 }
    for (const [name, value] of Object.entries(inherited)) {
      Object.defineProperty(Object.prototype, name, { value, configurable: true, writable: true })
    }
    let response
    try {
      assert.equal(({}).turnId, turnId)
      response = await guest.send('/v1/doctor/message', '{}')
    } finally {
      for (const name of Object.keys(inherited)) delete Object.prototype[name]
    }
    assert.equal(response.status, 200)
    const minted = (await response.json()).turnId
    assert.match(minted, /^turn-[0-9a-f]{32}$/)
    const turn = (await store.read(thread)).state.turns.at(-1)
    assert.deepEqual([turn.id, turn.action, turn.message], [minted, 'chat', ''])
    assert.equal((await guest.stream(minted)).at(-1).event, 'done')
  }
})

test('a signed-in install streamed as a guest finishes without checkpointing progress', async () => {
  const { client, store } = setup()
  assert.equal((await client({ session: 'valid' }).submit('install', { action: 'install' })).status, 200)
  const guest = client()
  assert.deepEqual(await guest.stream('install'), [
    { id: '1', event: 'text', data: { text: copy.sessionRequired } },
    { id: '2', event: 'done', data: {} },
  ])
  assert.equal((await store.read(thread)).state.install, null)
  assert.equal((await guest.submit('answer', { message: 'Quero ajuda.' })).status, 200)
})

test('a permanent Arca refusal is committed and subsequent turns can run', async () => {
  const { client } = setup({ cloud: () => new Response(null, { status: 422 }) })
  const signedIn = client({ session: 'valid' })
  assert.equal((await signedIn.submit('notify', { action: 'notify', product: 'omni' })).status, 200)
  const reply = await signedIn.stream('notify')
  assert.deepEqual(reply.map(({ id, event }) => [id, event]), [['1', 'text'], ['2', 'done']])
  assert.deepEqual(await signedIn.stream('notify', '1'), reply.slice(1))
  assert.equal((await signedIn.submit('answer', { message: 'Quero ajuda.' })).status, 200)
  assert.equal((await signedIn.stream('answer')).at(-1).event, 'done')
})

const workspace = 'https://workspace.example.test/'
const welcome = { authenticated: true, deployment: { projectId: 'project', deployId: 'deploy' } }
const sseHeaders = { 'content-type': 'text/event-stream' }
const frame = (event, data) => `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`

test('an unrecognized Arca session never starts install progress', async () => {
  const { client, store } = setup({ cloud: () => Response.json({ authenticated: false }) })
  const signedIn = client({ session: 'expired-session' })
  assert.equal((await signedIn.submit('install', { action: 'install' })).status, 200)
  assert.deepEqual((await signedIn.stream('install')).map(item => item.event), ['text', 'done'])
  assert.equal((await store.read(thread)).state.install, null)
  assert.equal((await signedIn.submit('answer', { message: 'Quero ajuda.' })).status, 200)
})

test('an expired or legacy pending turn gives way to a new turn', async () => {
  for (const expiresAt of [1, undefined]) {
    const { client, store } = setup()
    const guest = client()
    const pending = { id: 'abandoned', action: 'chat', message: '', events: [], expiresAt }
    assert.equal(await store.write(thread, 0, { turns: [pending], install: null }), true)
    assert.equal((await guest.submit('answer', { message: 'Quero ajuda.' })).status, 200)
    assert.deepEqual(await guest.stream('abandoned'), [
      { id: '1', event: 'text', data: { text: copy.turnExpired } },
      { id: '2', event: 'done', data: {} },
    ])
    assert.equal((await guest.stream('answer')).at(-1).event, 'done')
  }
})

test('malformed progress commits a recoverable final reply', async () => {
  const { client } = setup({ cloud: url => url.includes('/v1/welcome?')
    ? Response.json(welcome) : new Response(frame('progress', { stage: 0 }), { headers: sseHeaders }),
  })
  const signedIn = client({ session: 'valid' })
  assert.equal((await signedIn.submit('install', { action: 'install' })).status, 200)
  assert.deepEqual((await signedIn.stream('install')).map(item => item.event), ['deployment', 'text', 'done'])
  assert.equal((await signedIn.submit('answer', { message: 'Quero ajuda.' })).status, 200)
  assert.equal((await signedIn.stream('answer')).at(-1).event, 'done')
})

test('35 progress updates leave room for both terminal cards', async () => {
  const progress = Array.from({ length: 35 }, (_, i) => frame('progress', {
    stage: 2, card: { root: 'meter', elements: { meter: { props: { progress: i + 1 } } } },
  }))
  const deploy = ': ping\n\nevent: keepalive\ndata: ignored\n\n' + progress.join('') + frame('ready', { url: workspace })
  const { client } = setup({ cloud: url => url.includes('/v1/welcome?')
    ? Response.json(welcome) : new Response(deploy, { headers: sseHeaders }),
  })
  const signedIn = client({ session: 'valid' })
  assert.equal((await signedIn.submit('install', { action: 'install' })).status, 200)
  const reply = await signedIn.stream('install')
  const cards = reply.filter(item => item.event === 'card').map(item => item.data.elements[item.data.root])
  assert.equal(cards.length, 32)
  assert.equal(cards.at(-2).props.progress, 100)
  assert.equal(cards.at(-1).type, 'OpenProductCard')
  assert.deepEqual(reply.find(item => item.event === 'ready').data, { projectId: 'project', deployId: 'deploy', url: workspace })
  assert.equal(reply.at(-1).event, 'done')
})

test('the chat cap leaves room for an install and a confirmed zero-charge retry', async () => {
  const { client } = setup({ cloud: (url, options) => {
    if (url.includes('/v1/welcome?')) return Response.json(welcome)
    if (url.endsWith('/deploys')) {
      assert.deepEqual(JSON.parse(options.body), { retryOf: 'deploy' })
      return Response.json({ id: 'retry' })
    }
    if (url.endsWith('/deploy/stream')) {
      return new Response(frame('failed', { chargedCredits: 0 }), { headers: sseHeaders })
    }
    assert.ok(url.endsWith('/retry/stream'))
    return new Response(frame('ready', { url: workspace }), { headers: sseHeaders })
  } })
  const signedIn = client({ session: 'valid' })
  for (let i = 1; i <= 24; i++) {
    assert.equal((await signedIn.submit('chat-' + i, { message: 'Quero ajuda.' })).status, 200)
    assert.equal((await signedIn.stream('chat-' + i)).at(-1).event, 'done')
  }
  await assertError(await signedIn.submit('chat-25', { message: 'Mais uma.' }), 409, 'thread_full', copy.threadFull)
  assert.equal((await signedIn.submit('install', { action: 'install' })).status, 200)
  assert.ok((await signedIn.stream('install')).some(item => item.event === 'failed'))
  assert.equal((await signedIn.submit('retry', { action: 'retry' })).status, 200)
  assert.ok((await signedIn.stream('retry')).some(item => item.event === 'ready'))
})

test('a stalled deployment read times out, cancels its body, and resumes on reconnect', async () => {
  let canceled = false
  let ready = false
  const paths = []
  const { client } = setup({ deployIdleMs: 20, cloud: url => {
    paths.push(new URL(url).pathname)
    if (url.includes('/v1/welcome?')) return Response.json(welcome)
    const body = ready ? frame('ready', { url: workspace }) : new ReadableStream({
      start(output) { output.enqueue(new TextEncoder().encode(': keepalive\n\n')) },
      cancel() { canceled = true },
    })
    return new Response(body, { headers: sseHeaders })
  } })
  const signedIn = client({ session: 'valid' })
  assert.equal((await signedIn.submit('install', { action: 'install' })).status, 200)
  const interrupted = await signedIn.stream('install')
  assert.deepEqual(interrupted.map(item => item.event), ['deployment', 'error'])
  assert.equal(interrupted.at(-1).id, undefined)
  assert.equal(canceled, true)
  ready = true
  const resumed = await signedIn.stream('install', interrupted[0].id)
  assert.equal(resumed[0].id, '2')
  assert.equal(resumed.at(-1).event, 'done')
  assert.deepEqual(paths, ['/v1/welcome', '/v1/projects/project/deploys/deploy/stream', '/v1/projects/project/deploys/deploy/stream'])
})

test('a stale JetStream revision cannot overwrite the checkpoint', async () => {
  const kv = memoryKv()
  const active = doctorCheckpoints(kv)
  const standby = doctorCheckpoints(kv)
  assert.equal(await active.write(thread, 0, { turns: [] }), true)
  const snapshot = await standby.read(thread)
  assert.equal(await active.write(thread, snapshot.revision, { turns: ['current'] }), true)
  assert.equal(await standby.write(thread, snapshot.revision, { turns: ['stale'] }), false)
  assert.deepEqual((await standby.read(thread)).state.turns, ['current'])
})

test('the packaged cards load in isolation and match the PT-BR source bytes', async t => {
  const dir = await scratch(t)
  const manifest = new URL('../package.json', import.meta.url)
  const { files } = JSON.parse(await readFile(manifest, 'utf8'))
  for (const file of ['src/doctor-tools.js', 'locale/pt-br.json']) {
    assert.ok(files.includes(file))
  }
  await copyFile(manifest, join(dir, 'package.json'))
  const host = join(dir, 'src')
  const locale = join(dir, 'locale')
  await mkdir(host)
  await mkdir(locale)
  const source = new URL('../locale/pt-br.json', import.meta.url)
  await copyFile(new URL('../src/doctor-tools.js', import.meta.url), join(host, 'doctor-tools.js'))
  await copyFile(source, join(locale, 'pt-br.json'))
  const packaged = await import(pathToFileURL(join(host, 'doctor-tools.js')).href)
  assert.deepEqual(await readFile(join(locale, 'pt-br.json')), await readFile(source))
  assert.deepEqual(packaged.doctorCopy, JSON.parse(await readFile(source, 'utf8')))
  assert.equal(packaged.openProductCard().elements.card.props.label, copy.openLabel)
})

async function replicaConfig(t, port = 8788, overrides = {}) {
  const dir = await scratch(t)
  const creds = join(dir, 'creds')
  await writeFile(creds, 'fake NATS credentials')
  const env = {
    DOCTOR_NATS_SERVERS: 'nats://nats.example.test:4222', DOCTOR_NATS_CREDS: creds, DOCTOR_NATS_BUCKET: 'TEST_DOCTOR',
    DOCTOR_REPLICA_ID: 'a', DOCTOR_ROUTER_ORIGIN: 'https://router.example.test', DOCTOR_FLEET_TOKEN: 'fleet-secret',
    DOCTOR_ARCA_ORIGIN: origin, DOCTOR_ISSUER: issuer, DOCTOR_PROVIDER: 'fake', DOCTOR_MODEL: 'fake-model',
    DOCTOR_HOST: '127.0.0.1', DOCTOR_PORT: String(port), DOCTOR_DEPLOY_IDLE_MS: '500',
    ...overrides,
  }
  for (const [key, value] of Object.entries(env)) {
    const previous = process.env[key]
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
    t.after(() => {
      if (previous === undefined) delete process.env[key]
      else process.env[key] = previous
    })
  }
}

function fakeReplica() {
  const kv = memoryKv()
  const llmCalls = []
  let closed = 0
  return {
    llmCalls,
    closed: () => closed,
    ctx: { llm: {
      resolveModelInfo: async (provider, model) => assert.deepEqual([provider, model], ['fake', 'fake-model']),
      async *stream(options) {
        llmCalls.push(options)
        yield { type: 'block-end', block: { type: 'text', text: ' Team ' } }
        yield { type: 'finish', reason: { kind: 'stop' } }
      },
    } },
    dependencies: {
      connect: async ({ servers, authenticator }) => {
        assert.deepEqual(servers, ['nats://nats.example.test:4222'])
        assert.equal(authenticator, 'fake NATS credentials')
        return { isClosed: () => closed > 0, close: async () => { closed++ } }
      },
      credsAuthenticator: bytes => bytes.toString(),
      Kvm: class {
        open(bucket, options) {
          assert.equal(bucket, 'TEST_DOCTOR')
          assert.deepEqual(options, { allow_direct: false, timeout: 1200 })
          return kv
        }
      },
    },
  }
}

async function loopbackPort() {
  const reservation = createServer()
  await new Promise((resolve, reject) => reservation.once('error', reject).listen(0, '127.0.0.1', resolve))
  const { port } = reservation.address()
  await new Promise((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()))
  return port
}

test('startDoctorReplica serves loopback HTTP with fake NATS, DSH and router', { timeout: 5000 }, async t => {
  const port = await loopbackPort()
  await replicaConfig(t, port)
  const realFetch = globalThis.fetch
  const heartbeat = Promise.withResolvers()
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    try {
      assert.equal(url, 'https://router.example.test/internal/heartbeat')
      assert.deepEqual(JSON.parse(options.body), { id: 'a', healthy: true })
      assert.equal(options.headers.authorization, 'Bearer fleet-secret')
      heartbeat.resolve()
    } catch (error) { heartbeat.reject(error) }
    return new Response(null, { status: 204 })
  })
  const replica = fakeReplica()
  let dispose
  replica.ctx.effect = mount => { dispose = mount() }
  const send = (path, options) => realFetch('http://127.0.0.1:' + port + path, {
    ...options, headers: { ...options?.headers, authorization: 'Bearer fleet-secret' },
  })
  await startDoctorReplica(replica.ctx, replica.dependencies)
  t.after(dispose)
  await heartbeat.promise
  assert.equal((await send('/health')).status, 204)
  await assertError(await realFetch('http://127.0.0.1:' + port + '/health'), 401, 'fleet_unauthorized', copy.fleetUnauthorized)
  await assertError(await send('/v1/doctor/message', {
    method: 'POST', body: 'x'.repeat(25 * 1024),
  }), 413, 'request_too_large', copy.requestTooLarge)
  const client = caller(send, { name: 'Convidada' })
  assert.equal((await client.submit('hello')).status, 200)
  assert.match((await client.stream('hello'))[0].data.text, /Oi, Convidada!/)
  assert.equal((await client.submit('answer', { message: 'Quero ajuda.' })).status, 200)
  assert.equal((await client.stream('answer'))[0].data.text, copy.followupTeam)
  assert.equal(replica.llmCalls[0].sessionId, thread)
  assert.deepEqual(replica.llmCalls[0].tools, [])
  assert.match(replica.llmCalls[0].system, /português/i)
})

for (const [name, router] of [['omitted', undefined], ['empty', '']]) {
  test(`startDoctorReplica serves direct requests with ${name} DOCTOR_ROUTER_ORIGIN`, { timeout: 5000 }, async t => {
    const port = await loopbackPort()
    await replicaConfig(t, port, { DOCTOR_ROUTER_ORIGIN: router })
    const realFetch = globalThis.fetch
    const outbound = t.mock.method(globalThis, 'fetch', () => assert.fail('unexpected outbound fetch'))
    const replica = fakeReplica()
    let dispose
    replica.ctx.effect = mount => { dispose = mount() }
    await startDoctorReplica(replica.ctx, replica.dependencies)
    t.after(async () => {
      await dispose()
      assert.equal(replica.closed(), 1)
      assert.equal(outbound.mock.callCount(), 0)
    })

    const base = 'http://127.0.0.1:' + port
    const headers = { authorization: 'Bearer fleet-secret' }
    await assertError(await realFetch(base + '/health'), 401, 'fleet_unauthorized', copy.fleetUnauthorized)
    assert.equal((await realFetch(base + '/health', { headers })).status, 204)
    const history = await realFetch(base + '/v1/doctor/history', { headers: {
      ...headers, 'x-doctor-issuer': issuer, 'x-doctor-subject': 'convidada', 'x-doctor-invite': 'invite-one',
    } })
    assert.equal(history.status, 200)
    assert.deepEqual(await history.json(), { turns: [] })
  })
}

for (const router of ['http://router.example.test', 'https://router.example.test/path', '   ']) {
  test(`startDoctorReplica rejects invalid DOCTOR_ROUTER_ORIGIN ${JSON.stringify(router)}`, async t => {
    await replicaConfig(t, 8788, { DOCTOR_ROUTER_ORIGIN: router })
    const { ctx, dependencies } = fakeReplica()
    await assert.rejects(startDoctorReplica(ctx, dependencies), { message: 'Invalid DOCTOR_ROUTER_ORIGIN' })
  })
}

test('startDoctorReplica closes NATS when the DSH effect scope has unloaded', async t => {
  await replicaConfig(t)
  const replica = fakeReplica()
  const inactive = new Error('INACTIVE_EFFECT')
  replica.ctx.effect = () => { throw inactive }
  await assert.rejects(startDoctorReplica(replica.ctx, replica.dependencies), error => error === inactive)
  assert.equal(replica.closed(), 1)
})

test('replica handler refuses a caller when the fleet secret is absent', async () => {
  const replica = replicaHandler(() => assert.fail('unexpected dispatch'), { secret: undefined })
  const response = await replica(new Request(origin + '/v1/doctor/history', {
    headers: { authorization: 'Bearer undefined' },
  }))
  await assertError(response, 401, 'fleet_unauthorized', copy.fleetUnauthorized)
})

test('thread checkpoints isolate subject and invite, and the issuer must be verified', async () => {
  const store = doctorCheckpoints(memoryKv())
  const doctor = createCloudDoctor({ store, issuer })
  const send = (subject, invite, path = '/v1/doctor/history', body, claimIssuer = issuer) => doctor(new Request(origin + path, {
    headers: { 'x-doctor-issuer': claimIssuer, 'x-doctor-subject': subject, 'x-doctor-invite': invite },
    ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}),
  }))
  assert.equal((await send('convidada', 'invite-one', '/v1/doctor/message', { turnId: 'private-turn' })).status, 200)
  assert.match(thread, /^[0-9a-f]{64}$/)
  assert.notEqual(doctorKey('ab', 'c'), doctorKey('a', 'bc'))
  const { state } = await store.read(thread)
  assert.equal(state.turns[0].id, 'private-turn')
  for (const [subject, invite] of [['outra', 'invite-one'], ['convidada', 'invite-two']]) {
    const response = await send(subject, invite)
    assert.equal(response.status, 200)
    assert.deepEqual(await response.json(), { turns: [] })
  }
  await assertError(await send('convidada', 'invite-one', '/v1/doctor/history', undefined, 'https://other.example.test'),
    401, 'session_required', copy.sessionRequired)
})

test('JetStream create and update only swallow the two revision-conflict errors', async () => {
  let code = 10071
  const fail = async () => { throw Object.assign(new Error('write rejected'), { code }) }
  const store = doctorCheckpoints({ create: fail, update: fail })
  for (const revision of [0, 1]) {
    for (code of [10071, 10164]) assert.equal(await store.write(thread, revision, { turns: [] }), false)
    code = 10039
    await assert.rejects(store.write(thread, revision, { turns: [] }), { code })
  }
})

test('pending turns keep their 30-minute expiry and the action budget is independent', async () => {
  const { client, store } = setup({ cloud: () => Response.json({ subscribed: true }) })
  const signedIn = client({ session: 'valid' })
  const before = Date.now()
  assert.equal((await signedIn.submit('first', { message: 'Quero ajuda.' })).status, 200)
  const pending = (await store.read(thread)).state.turns[0]
  assert.ok(pending.expiresAt >= before + 30 * 60 * 1000 && pending.expiresAt <= Date.now() + 30 * 60 * 1000)
  assert.equal((await signedIn.submit('first', { message: 'Quero ajuda.' })).status, 200)
  await assertError(await signedIn.submit('first', { message: 'Outra mensagem.' }), 409, 'turn_conflict', copy.turnConflict)
  await assertError(await signedIn.submit('second'), 409, 'turn_pending', copy.turnPending)
  assert.equal((await signedIn.stream('first')).at(-1).event, 'done')
  for (let i = 1; i <= 8; i++) {
    assert.equal((await signedIn.submit(`notify-${i}`, { action: 'notify', product: 'genie' })).status, 200)
    assert.equal((await signedIn.stream(`notify-${i}`)).at(-1).event, 'done')
  }
  await assertError(await signedIn.submit('notify-9', { action: 'notify', product: 'genie' }), 409, 'thread_full', copy.threadFull)
  assert.equal((await signedIn.submit('second')).status, 200)
  const family = (await signedIn.stream('second')).find(item => item.event === 'card').data
  assert.deepEqual(family, { root: 'card', elements: { card: {
    type: 'FamilyMenuCard', props: { title: copy.familyTitle, items: ['Automagik', 'Genie', 'Omni', 'Mykes'] }, children: [],
  } } })
})

test('an unconfirmed charge makes retry rejoin the existing deployment without starting another', async () => {
  const paths = []
  const { client } = setup({ cloud: (url, options) => {
    paths.push(new URL(url).pathname)
    assert.equal(options.method, undefined)
    return url.includes('/v1/welcome?') ? Response.json(welcome)
      : new Response(frame('failed', { chargedCredits: '0' }), { headers: sseHeaders })
  } })
  const signedIn = client({ session: 'valid' })
  for (const action of ['install', 'retry']) {
    assert.equal((await signedIn.submit(action, { action })).status, 200)
    const reply = await signedIn.stream(action)
    assert.deepEqual(reply.map(item => item.event), ['deployment', 'failed', 'card', 'done'])
    assert.equal(Object.hasOwn(reply[1].data, 'chargedCredits'), false)
    assert.deepEqual(reply[2].data.elements.card, { type: 'ErrorRecoveryCard', children: [], props: {
      title: copy.errorTitle, error: copy.errorUnconfirmed, recovery: copy.retryStatus,
    } })
  }
  assert.deepEqual(paths, ['/v1/welcome', '/v1/projects/project/deploys/deploy/stream', '/v1/projects/project/deploys/deploy/stream'])
})

test('oversized frames and unsafe workspace URLs cannot produce ready cards', async () => {
  for (const deploy of [
    'x'.repeat(65537),
    frame('ready', { url: workspace, padding: 'x'.repeat(65537) }),
    frame('ready', { url: 'http://workspace.example.test/' }),
    frame('ready', { url: 'https://user:password@workspace.example.test/' }),
  ]) {
    const { client, store } = setup({ cloud: url => url.includes('/v1/welcome?') ? Response.json(welcome)
      : new Response(deploy, { headers: sseHeaders }) })
    const signedIn = client({ session: 'valid' })
    assert.equal((await signedIn.submit('install', { action: 'install' })).status, 200)
    assert.deepEqual((await signedIn.stream('install')).map(item => item.event), ['deployment', 'text', 'done'])
    const saved = (await store.read(thread)).state.install
    assert.equal(saved.phase, 'watch')
    assert.equal(saved.url, undefined)
  }
})

test('unhealthy replicas reject health probes and same-length bad bearers cannot dispatch', async () => {
  const secret = 'test-fleet-token'
  const replica = replicaHandler(() => assert.fail('unexpected dispatch'), { check: async () => false, secret })
  await assertError(await replica(new Request(origin + '/health', { headers: { authorization: `Bearer ${secret}` } })),
    503, 'replica_unavailable', copy.replicaUnavailable)
  await assertError(await replica(new Request(origin + '/v1/doctor/history', { headers: { authorization: 'Bearer test-fleet-tokeX' } })),
    401, 'fleet_unauthorized', copy.fleetUnauthorized)
})
