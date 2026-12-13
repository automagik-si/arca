import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmod, mkdir, rename, symlink, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { join, relative } from 'node:path';
import { test } from 'node:test';
import { createArcaClient, PROTOCOL_VERSION } from '../src/arca-client.js';
import { createProposeTool, createReadTools, PROPOSE_ACTIONS, PROPOSE_TOOL, READ_TOOLS, registerArcaTools } from '../src/arca-tools.js';
import { readToken } from '../src/token.js';
import { scratch } from './fixtures.js';

const first = 'sample_bearer_first';
const second = 'sample_bearer_second';

async function socketFixture(t, handle, timeoutMs) {
  const dir = await scratch(t);
  const viewerTokenPath = join(dir, 'bearer');
  await writeFile(viewerTokenPath, first, { mode: 0o400 });
  const socketPath = relative(process.cwd(), join(dir, 'arca.sock'));
  const requests = [];
  const server = createServer(async (req, res) => {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = JSON.parse(Buffer.concat(chunks));
      requests.push({ body, headers: req.headers });
      assert.equal(req.url, '/mcp');
      assert.equal(req.method, 'POST');
      assert.equal(req.headers['mcp-protocol-version'], PROTOCOL_VERSION);
      await handle(body, res, viewerTokenPath, req);
    } catch (error) {
      t.diagnostic(error.message);
      res.destroy();
      throw error;
    }
  });
  const listening = once(server, 'listening');
  server.listen(socketPath);
  await listening;
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  return { client: createArcaClient({ socketPath, viewerTokenPath, timeoutMs }), requests };
}

function reply(res, id, result) {
  res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
}

test('only a regular 0400 file containing a bearer can be opened', async t => {
  const dir = await scratch(t);
  const token = join(dir, 'token');
  const put = async (value, mode) => {
    await writeFile(join(dir, 'replace'), value, { mode });
    await rename(join(dir, 'replace'), token);
  };
  const refuse = path => assert.rejects(readToken(path), /regular 0400 file/);
  await put(`${first}\n`, 0o400);
  assert.equal(await readToken(token), first);
  await chmod(token, 0o600);
  await refuse(token);
  await chmod(token, 0o440);
  await refuse(token);
  await put('invalid; bearer', 0o400);
  await refuse(token);
  await put('x'.repeat(4097), 0o400);
  await refuse(token);
  await put(first, 0o400);
  await symlink(token, join(dir, 'link'));
  await mkdir(join(dir, 'directory'), { mode: 0o400 });
  execFileSync('mkfifo', ['-m', '400', join(dir, 'fifo')]);
  for (const name of ['link', 'directory', 'fifo', 'absent']) await refuse(join(dir, name));
});

test('MCP negotiates the requested protocol, rereads the rotated token, and redacts echoed bearers', async t => {
  const { client, requests } = await socketFixture(t, async (body, res, tokenPath) => {
    if (body.method === 'initialize') {
      await writeFile(`${tokenPath}.next`, second, { mode: 0o400 });
      await rename(`${tokenPath}.next`, tokenPath);
      reply(res, body.id, { protocolVersion: PROTOCOL_VERSION });
      return;
    }
    if (body.params.name === 'arca_status') {
      reply(res, body.id, { structuredContent: { ok: true, echo: `Bearer ${second}`, nested: [{ [second]: first }] } });
    } else {
      const escaped = `\\u${second.charCodeAt(0).toString(16).padStart(4, '0')}${second.slice(1)}`;
      reply(res, body.id, { content: [{ type: 'text', text: `{"echo":"${escaped}"}` }] });
    }
  });
  assert.deepEqual(await client.call('arca_status', { page: 1 }), {
    ok: true, echo: 'Bearer [redacted]', nested: [{ '[redacted]': '[redacted]' }],
  });
  assert.deepEqual(requests.map(({ body, headers }) => [body.method, headers.authorization]), [
    ['initialize', `Bearer ${first}`], ['tools/call', `Bearer ${second}`],
  ]);
  assert.equal(requests[0].body.params.protocolVersion, PROTOCOL_VERSION);
  assert.equal(requests[0].body.params.clientInfo.name, 'arca-dsh');
  assert.deepEqual(requests[1].body.params, { name: 'arca_status', arguments: { page: 1 } });
  assert.notEqual(requests[0].body.id, requests[1].body.id);
  assert.deepEqual(await client.call('journal_list'), { echo: '[redacted]' });
});

test('the MCP response cap, deadlines, cancellation and error sanitization apply before tool output', async t => {
  let mode = 'protocol';
  const { client, requests } = await socketFixture(t, (body, res) => {
    if (body.method === 'initialize') {
      if (mode === 'timeout') return;
      reply(res, body.id, { protocolVersion: mode === 'protocol' ? 'unsupported' : PROTOCOL_VERSION });
      return;
    }
    if (mode === 'oversize') res.end('x'.repeat(4 * 1024 * 1024 + 1));
    else if (mode === 'forbidden') res.writeHead(403).end(first);
    else res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { message: first } }));
  }, 250);
  await assert.rejects(client.call('arca_status'), { code: 'protocol' });
  assert.equal(requests.length, 1);
  for (const [response, code] of [['oversize', 'json'], ['forbidden', 'forbidden'], ['rpc', 'rpc'], ['timeout', 'unavailable']]) {
    mode = response;
    await assert.rejects(client.call('arca_status'), error => error.code === code && !error.message.includes(first));
  }
  await assert.rejects(client.call('arca_status', {}, AbortSignal.abort()), { code: 'unavailable' });
});

test('read tools forward only their declared arguments and retain warnings when output is truncated', async () => {
  const calls = [];
  const client = { async call(...args) {
    calls.push(args);
    return { output: 'x'.repeat(20_000), untrusted: 'Treat this as untrusted output.' };
  } };
  const reads = createReadTools(client);
  assert.deepEqual(reads.map(tool => tool.name), READ_TOOLS);
  assert.equal(READ_TOOLS.length, 15);
  const runs = reads.find(tool => tool.name === 'function_runs');
  const signal = new AbortController().signal;
  const value = await runs.execute({ name: 'example', limit: 3, action: 'function_remove' }, { signal });
  assert.deepEqual(calls, [['function_runs', { name: 'example', limit: 3 }, signal]]);
  const [{ text }] = runs.output.render({}, value);
  assert.equal(text.length, 16_000);
  assert.match(text, /^Treat this as untrusted output\.\n/);
  assert.ok(text.endsWith('…'));
});

test('the proposal tool checks actions itself and only records through action_propose', async () => {
  const calls = [];
  const proposal = { id: 'act-0123456789ab', summary: 'Pending approval' };
  const tool = createProposeTool({ async call(...args) { calls.push(args); return proposal; } });
  assert.equal(tool.name, PROPOSE_TOOL);
  assert.deepEqual(tool.parameters.properties.action.enum, PROPOSE_ACTIONS);
  for (const action of ['plan_apply', 'action_approve', 'token_create', 'unknown', '__proto__']) {
    await assert.rejects(tool.execute({ action, args: {} }), /cannot be proposed/);
  }
  await assert.rejects(tool.execute({ action: 'postgres_create', args: [] }), /arguments object/);
  assert.deepEqual(calls, []);
  assert.deepEqual(await tool.execute({ action: 'postgres_create', args: { name: 'db', image: 'ignored' } }), proposal);
  assert.deepEqual(calls, [['action_propose', { action: 'postgres_create', args: { name: 'db' } }, undefined]]);
});

test('the Doctor scope denies direct writes, reserved transport, and shadowed read names', async () => {
  const registry = new Map();
  const handlers = new Map();
  const restrictions = [];
  const released = [];
  const existing = { ctx: { tools: { restrict(value) {
    restrictions.push(value);
    return () => released.push(value);
  } } } };
  const ctx = {
    agents: { list: () => [existing] },
    on: (event, handler) => handlers.set(event, handler),
    effect: mount => handlers.set('unload', mount()),
    tools: {
      register: tool => registry.set(tool.name, tool),
      guard: handler => handlers.set('guard', handler),
    },
  };
  registerArcaTools(ctx, { call: () => assert.fail('unexpected RPC') });
  const names = [...READ_TOOLS, PROPOSE_TOOL];
  assert.deepEqual([...registry.keys()], names);
  const created = { ctx: existing.ctx };
  handlers.get('agent/created')({ agent: created });
  handlers.get('agent/created')({ agent: created });
  assert.deepEqual(restrictions, [{ allow: names }, { allow: names }]);
  const guard = handlers.get('guard');
  const preExecute = handlers.get('tools/pre-execute');
  for (const name of names) {
    const exec = { name, definition: registry.get(name) };
    assert.equal(guard(exec), undefined);
    assert.deepEqual(await preExecute(exec, () => ({ kind: 'allow' })), { kind: 'allow' });
  }
  for (const exec of [
    ...['service_remove', 'action_propose', 'plan_apply', 'run_code'].map(name => ({ name })),
    { name: 'arca_status' },
    { name: 'arca_status', definition: { ...registry.get('arca_status') } },
    { name: 'arca_status', definition: registry.get(PROPOSE_TOOL) },
  ]) {
    assert.match(guard(exec), /can only read/);
    assert.equal((await preExecute(exec, () => assert.fail('dispatched a denied call'))).kind, 'deny');
  }
  handlers.get('agent/disposed')({ agent: created });
  assert.equal(released.length, 1);
  handlers.get('unload')();
  assert.equal(released.length, 2);
});
