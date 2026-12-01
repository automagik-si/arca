import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { chromium } from 'playwright';

// A host setup card ends by the owner's page passkey approval, its own expiry or a restart of the Arca that holds it:
// Arca refuses every decline of it, so its approval page offers none, for its own card or a linked host's. The listing
// marks such a card passkeyOnly.
const here = fileURLToPath(new URL('.', import.meta.url));
const approvePage = (await readFile(join(here, '../../../crates/arca/src/approve_page.html'), 'utf8'))
  .replace('__ARCA_CREDENTIAL_IDS__', '[&quot;AQID&quot;]')
  .replace('__ARCA_SETUP_COMMAND__', 'arca setup-code');

function card({ id, action, summary, args, details, host, linkedHost, passkeyOnly, unsupported }) {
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
  if (!unsupported) {
    plan.statement = JSON.stringify({
      action,
      expiresAt: new Date(plan.expiresAt).toISOString(),
      host,
      issuedAt: new Date(now).toISOString(),
      nonce: '0123456789abcdef0123456789abcdef',
      paramsDigest: plan.argsDigest,
      target: id,
    });
  }
  if (linkedHost) plan.linkedHost = linkedHost;
  if (passkeyOnly) plan.passkeyOnly = true;
  if (unsupported) plan.unsupported = true;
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

const plans = (extra = []) => [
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
  ...extra,
];

// The approval page over a fake Arca listing `listed`; every decline is refused as `refusal`.
async function open(t, listed = plans(), refusal = 'PasskeyOnly') {
  const declines = [];
  const server = createServer((req, res) => {
    const path = new URL(req.url, 'http://local').pathname;
    const json = (status, value) => {
      res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(value));
    };
    if (path === '/approve') { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); res.end(approvePage); return; }
    if (path === '/approve/plans') { json(200, { plans: listed, passkeysTrusted: 1, linkedHosts: [{ name: 'beta', read: true }] }); return; }
    if (path === '/approve/decline') {
      declines.push(path);
      json(403, { refusal, message: "only the owner's passkey on the approval page decides it" });
      return;
    }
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

test('a decline Arca refuses because only the passkey decides the card is told in words, not as a code', async (t) => {
  const { page, declines } = await open(t);
  const shown = page.locator('article.card.plan.action', { hasText: 'Create the service nats' });
  await shown.getByRole('button', { name: 'Decline' }).click();
  const note = shown.locator('.card-note');
  await note.waitFor();
  const text = await note.innerText();
  assert.deepEqual(
    [declines.length, /only your passkey/i.test(text), /\(PasskeyOnly\)/.test(text)],
    [1, true, false],
    text,
  );
});

test("a linked card this page's Arca cannot sign is shown as unsupported, with no Approve or Decline", async (t) => {
  const unsupported = card({
    id: 'act-00aa11bb22d0',
    action: 'a_future_action',
    summary: 'Do the future thing on beta',
    args: {},
    details: [{ label: 'Thing', value: 'future' }],
    host: 'beta.example',
    linkedHost: 'beta',
    unsupported: true,
  });
  const { page } = await open(t, plans([unsupported]));
  const shown = page.locator('article.card.plan.action', { hasText: 'Do the future thing on beta' });
  await shown.waitFor();
  const text = await shown.innerText();
  assert.deepEqual(
    [
      await shown.locator('button.approve').count(),
      await shown.getByRole('button', { name: 'Decline' }).count(),
      /Upgrade this page's Arca, or approve it on beta's own page if it serves one/.test(text),
    ],
    [0, 0, true],
    text,
  );
  // The cards beside it are drawn as ever.
  assert.equal((await offered(page, 'Create the service nats')).decline, 1);
});
