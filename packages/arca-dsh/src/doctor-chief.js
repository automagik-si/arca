import { readFileSync } from 'node:fs'
import { doctorErrorResponse } from './doctor-cloud.js'
import { doctorCopy as copy } from './doctor-tools.js'

const defaultPrompt = readFileSync(new URL('../profile/chief-prompt.md', import.meta.url), 'utf8')
const threadIdPattern = /^[A-Za-z0-9_-]{1,128}$/
const actionNamePattern = /^[a-z][a-z0-9_]{1,63}$/
const unsafeKeys = new Set(['__proto__', 'constructor', 'prototype'])
const invalidRequest = () => doctorErrorResponse(400, 'invalid_request', copy.invalidRequest)
const unavailable = () => doctorErrorResponse(503, 'replica_unavailable', copy.replicaUnavailable)

const plainObject = value => value !== null && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype
const onlyKeys = (value, ...keys) => Object.keys(value).every(key => keys.includes(key))
const textContent = (role, text) => ({ role, content: [{ type: 'text', text }] })

function cleanMessage(value) {
  if (typeof value !== 'string' || value.length > 4000) return ''
  return value.toWellFormed().replace(/\p{Cc}/gu, char => char === '\n' || char === '\t' ? char : '').trim()
}

function readInput(body) {
  if (!plainObject(body)) return null
  const { threadId, history = [], context = {}, actions = [] } = body
  const message = cleanMessage(body.message)
  if (typeof threadId !== 'string' || !threadIdPattern.test(threadId) || !message || !plainObject(context)
    || !Array.isArray(history) || history.length > 40 || !Array.isArray(actions) || actions.length > 32) return null

  const messages = []
  for (const turn of history) {
    if (!plainObject(turn) || !onlyKeys(turn, 'role', 'text') || !['user', 'assistant'].includes(turn.role)) return null
    const text = cleanMessage(turn.text)
    if (!text) return null
    messages.push(textContent(turn.role, text))
  }
  const allowedActions = new Map()
  for (const entry of actions) {
    if (typeof entry !== 'string' && (!plainObject(entry) || !onlyKeys(entry, 'name', 'description'))) return null
    const { name, description = '' } = typeof entry === 'string' ? { name: entry } : entry
    if (typeof name !== 'string' || !actionNamePattern.test(name) || allowedActions.has(name)
      || typeof description !== 'string' || description.length > 300) return null
    allowedActions.set(name, description.toWellFormed().replace(/[\p{Cc}\p{Zl}\p{Zp}]/gu, '').trim()
      .replace(/<\/allowed-actions>/gi, '<\\/allowed-actions>'))
  }
  let text = message
  if (Object.keys(context).length > 0) {
    const serialized = JSON.stringify(context).replace(/<\/fleet-context>/gi, '<\\/fleet-context>')
    text = `<fleet-context>\n${serialized}\n</fleet-context>\n\n${message}`
  }
  messages.push(textContent('user', text))
  return { threadId, messages, allowedActions }
}

function safeParameters(parameters) {
  if (!plainObject(parameters)) return false
  const pending = [parameters]
  while (pending.length) {
    for (const [key, value] of Object.entries(pending.pop())) {
      if (unsafeKeys.has(key)) return false
      if (value !== null && typeof value === 'object') pending.push(value)
    }
  }
  return true
}

function parseProposal(body, allowedActions) {
  let value
  try { value = JSON.parse(body) } catch { return null }
  if (!plainObject(value) || !onlyKeys(value, 'action', 'parameters')) return null
  const { action, parameters = {} } = value
  if (typeof action !== 'string' || !allowedActions.has(action) || !safeParameters(parameters)) return null
  return { action, parameters }
}

function parseChiefReply(text, finishReason, allowedActions) {
  let blocks = 0
  let proposal = null
  // Consume an unfinished fence through EOF and only parse blocks with a closing fence.
  const fence = /```arca-proposal\b([^\r\n]*)(?:\r?\n|$)([\s\S]*?)(^[ \t]*```[ \t]*(?=\r?$)|(?![\s\S]))/gm
  const reply = text.replace(fence, (_, opening, body, closing) => {
    blocks++
    if (blocks === 1 && !opening.trim() && closing && finishReason === 'stop' && allowedActions.size > 0) {
      proposal = parseProposal(body, allowedActions)
    }
    return ''
  }).trim()
  return { reply, proposal: blocks === 1 ? proposal : null }
}

export function createChiefChat({ complete, prompt = defaultPrompt }) {
  return async request => {
    for (const header of ['x-doctor-issuer', 'x-doctor-subject']) {
      const value = request.headers.get(header)
      if (value !== null && (!value || value.length > 256 || /[\p{Cc}\p{Cf}]/u.test(value))) return invalidRequest()
    }
    const input = readInput(await request.json().catch(() => null))
    if (!input) return invalidRequest()
    const { threadId, messages, allowedActions } = input
    const actionLines = [...allowedActions].map(([name, description]) => description ? `- ${name}: ${description}` : `- ${name}`)
    const actionPrompt = actionLines.length
      ? `<allowed-actions>\n${actionLines.join('\n')}\n</allowed-actions>`
      : 'Nenhuma ação executável está habilitada neste turno. Responda sem bloco de proposta.'
    const { signal } = request
    let result
    try {
      result = await complete({
        sessionId: 'chief:' + threadId, system: `${prompt.trim()}\n\n${actionPrompt}`, messages, maxTokens: 1024, signal,
      })
    } catch {
      signal.throwIfAborted()
    }
    if (!result?.text) return unavailable()
    const { reply, proposal } = parseChiefReply(result.text, result.finishReason, allowedActions)
    if (!reply && !proposal) return unavailable()
    return Response.json({ reply: reply || copy.chiefProposalReady, proposal }, { headers: { 'cache-control': 'no-store' } })
  }
}
