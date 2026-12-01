import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { chromium } from 'playwright';

// A host setup card ends only by the owner's passkey approval or by its own expiry: Arca refuses every decline of it, so
// its approval page offers none, for its own card or a linked host's. The listing marks such a card passkeyOnly.
const here = fileURLToPath(new URL('.', import.meta.url));
const approvePage = (await readFile(join(here, '../../../crates/arca/src/approve_page.html'), 'utf8'))
  .replace('__ARCA_CREDENTIAL_IDS__', '[&quot;AQID&quot;]')
  .replace('__ARCA_SETUP_COMMAND__', 'arca setup-code');

function card({ id, action, summary, args, details, host, linkedHost, passkeyOnly }) {
  const now = Date.now();
  const plan = {
    kind: 'action',
    id,
    action,
    summary,
    args,
    argsDigest: `${id.slice(4)}${'0'.repeat(52)}`,
    createdAt: now,
    expiresAt: now + 15 * 60 * 1000,
    details,
    host,
  };
  plan.statement = JSON.stringify({
    action,
    expiresAt: new Date(plan.expiresAt).toISOString(),
    host,
    issuedAt: new Date(now).toISOString(),
    nonce: '0123456789abcdef0123456789abcdef',
    paramsDigest: plan.argsDigest,
    target: id,
  });
  if (linkedHost) plan.linkedHost = linkedHost;
  if (passkeyOnly) plan.passkeyOnly = true;
  return plan;
}

const hostSetup = (id, host, linkedHost, list) => card({
  id,
  action: 'host_setup',
  summary: `Let operator-1 set up this host as root with the change list ${list}`,
  args: { manifest: list.padEnd(64, list[0]), executor: 'operator-1' },
  details: [
    { label: 'Host', value: 'this host' },
    { label: 'Change list', value: list.padEnd(64, list[0]) },
    { label: 'Run by', value: 'operator-1' },
  ],
  host,
  linkedHost,
  passkeyOnly: true,
});

const plans = () => [
  hostSetup('act-00aa11bb22cd', 'alpha.example', undefined, 'aaaaaaaaaaaa'),
  hostSetup('act-00aa11bb22cf', 'beta.example', 'beta', 'bbbbbbbbbbbb'),
  card({
    id: 'act-00aa11bb22ce',
    action: 'service_create',
    summary: 'Create the service nats on alpha.example',
    args: { name: 'nats', template: 'nats' },
    details: [{ label: 'Name', value: 'nats' }],
    host: 'alpha.example',
  }),
];

async function open(t) {
  const declines = [];
  const server = createServer((req, res) => {
    const path = new URL(req.url, 'http://local').pathname;
    const json = (value) => {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(value));
    };
    if (path === '/approve') { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); res.end(approvePage); return; }
    if (path === '/approve/plans') { json({ plans: plans(), passkeysTrusted: 1, linkedHosts: [{ name: 'beta', read: true }] }); return; }
    if (path === '/approve/decline') { declines.push(path); res.writeHead(403).end(); return; }
    res.writeHead(404).end();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { server.closeAllConnections?.(); server.close(resolve); }));
  const browser = await chromium.launch({ headless: true });
  t.after(() => browser.close());
  const page = await (await browser.newContext({ viewport: { width: 1440, height: 900 } })).newPage();
  await page.goto(`http://127.0.0.1:${server.address().port}/approve`);
  return { page, declines };
}

// What a card offers, read at once so a failing run shows every part of it.
async function offered(page, text) {
  const shown = page.locator('article.card.plan.action', { hasText: text });
  await shown.waitFor();
  return {
    approve: await shown.locator('button.approve').count(),
    decline: await shown.getByRole('button', { name: 'Decline' }).count(),
    saysPasskeyOnly: /only your passkey/i.test(await shown.innerText()),
  };
}

for (const [where, list] of [['on this host', 'aaaaaaaaaaaa'], ['on a linked host', 'bbbbbbbbbbbb']]) {
  test(`Arca's approval page offers no decline for a host setup card ${where}`, async (t) => {
    const { page, declines } = await open(t);
    assert.deepEqual(
      [await offered(page, `change list ${list}`), await offered(page, 'Create the service nats')],
      [{ approve: 1, decline: 0, saysPasskeyOnly: true }, { approve: 1, decline: 1, saysPasskeyOnly: false }],
      'the host setup card is approved with the passkey or lapses; another card still offers its decline',
    );
    assert.deepEqual(declines, []);
  });
}
