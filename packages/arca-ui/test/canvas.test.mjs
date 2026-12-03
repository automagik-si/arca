import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { networkInterfaces } from 'node:os';
import { extname } from 'node:path';
import { after, before, test } from 'node:test';

import { chromium } from 'playwright';

const dist = new URL('../dist/', import.meta.url);
const loopback = Object.values(networkInterfaces()).flat()
  .find((address) => address.internal && address.family === 'IPv4').address;
const types = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2',
};
const security = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'",
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
};
const markup = '<img src="/unexpected" onerror="document.title=1"><script>document.title=2</script>';
const stepUpUrl = 'https://id.automagik.si/passkey/solicitacao-demo';
const lookAhead = 600_000;
const approval = (id, props = {}) => ({
  id,
  kind: 'Aumentar espaço do projeto',
  summary: 'Dar mais espaço ao site de demonstração.',
  changes: [{ label: 'Espaço de armazenamento', before: '10 GB', after: '20 GB' }],
  destructive: false,
  stepUpRequired: false,
  stepUpUrl: null,
  expiresAt: new Date(Date.now() + lookAhead).toISOString(),
  status: 'pending',
  ...props,
});
const project = (props = {}) => ({
  id: 'projeto-demo',
  kind: 'cloud',
  name: 'Projeto demo',
  health: { status: 'healthy', summary: 'Os serviços estão funcionando normalmente.' },
  metrics: [{ label: 'Uso de memória', value: '2 de 8 GB em uso' }],
  services: [{ name: 'Site de demonstração', status: 'running', detail: 'Disponível para visitas.' }],
  recentActions: [{ summary: 'Site atualizado', occurredAt: '2026-01-01T14:00:00Z' }],
  ...props,
});

let browser;
before(async () => { browser = await chromium.launch(); });
after(async () => { await browser?.close(); });

function json(response, status, body) {
  response.writeHead(status, { 'Content-Type': 'application/json' });
  response.end(body === undefined ? '' : JSON.stringify(body));
}

async function fixture(t, { hasProjects = true, cards = [], viewport = { width: 1440, height: 900 } } = {}) {
  const cloud = project();
  const linked = project({
    id: 'node-home', kind: 'self-hosted', name: 'Nó de demonstração',
    health: { status: 'attention', summary: 'O espaço livre está acabando.' },
    metrics: [{ label: 'Espaço disponível', value: '4 GB livres' }],
    services: [{ name: 'Cópias de segurança', status: 'stopped' }],
    recentActions: [],
  });
  const aggregate = { hasProjects, projects: [cloud, linked] };
  const existing = new Map(cards.map((card) => [card.id, card]));
  const reads = new Map();
  const decisions = new Map();
  const posts = [];
  const streams = new Map();
  const expected = new Map();
  const violations = [];
  const loaded = new Set();

  const server = createServer(async (request, response) => {
    const { method, url } = request;
    const path = url.split('?')[0];
    for (const [name, value] of Object.entries(security)) response.setHeader(name, value);
    if (method === 'GET' && path === '/v1/canvas/aggregate') {
      const approvalIds = [...existing.values()].filter((card) => card.status === 'pending').map(({ id }) => id);
      return json(response, 200, { ...aggregate, pendingApprovalCount: approvalIds.length, approvalIds });
    }
    if (method === 'GET' && path === '/v1/canvas/events') {
      response.writeHead(200, { 'Content-Type': 'text/event-stream' });
      response.write(': connected\n\n');
      streams.set(response, url);
      response.on('close', () => streams.delete(response));
      return;
    }
    const [, id, operation] = /^\/v1\/approvals\/([^/]+)(?:\/(decide))?$/.exec(path) ?? [];
    if (id) {
      const card = existing.get(id);
      if (method === 'GET' && !operation) {
        const override = reads.get(id);
        if (override) return json(response, override.status, override.body);
        return json(response, card ? 200 : 404, card);
      }
      if (method === 'POST' && operation) {
        const chunks = [];
        for await (const chunk of request) chunks.push(chunk);
        const body = JSON.parse(Buffer.concat(chunks).toString());
        posts.push({ path, body, type: request.headers['content-type'], origin: request.headers.origin });
        const override = decisions.get(id);
        if (override) return json(response, override.status, override.body);
        if (!card || card.status !== 'pending') return json(response, 409, card);
        if (body.decision === 'approve' && (card.destructive || card.stepUpRequired)) {
          return json(response, 403);
        }
        card.status = body.decision === 'approve' ? 'approved' : 'declined';
        return json(response, 200, card);
      }
    }
    const file = path === '/canvas' || /^\/ap\/[^/]+\/?$/.test(path) ? 'canvas/index.html'
      : /^\/(?:canvas\/app\.(?:js|css)|shared\/[\w./-]+)$/.test(path) ? path.slice(1) : '';
    if (method === 'GET' && file && !file.includes('..')) {
      try {
        const bytes = await readFile(new URL(file, dist));
        response.writeHead(200, { 'Content-Type': types[extname(file)] ?? 'application/octet-stream' });
        return response.end(bytes);
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
    }
    response.writeHead(404).end();
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, loopback, resolve);
  });
  const origin = 'http://' + loopback + ':' + server.address().port;
  let page;
  t.after(async () => {
    try {
      await page?.close();
    } finally {
      await new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
        server.closeAllConnections();
      });
    }
  });
  page = await browser.newPage({ viewport, colorScheme: 'light', reducedMotion: 'reduce' });
  page.setDefaultTimeout(6000);
  page.setDefaultNavigationTimeout(8000);
  page.on('request', (request) => {
    if (new URL(request.url()).origin !== origin) violations.push(['external request', request.url()]);
  });
  page.on('requestfailed', (request) => {
    if (request.failure()?.errorText === 'net::ERR_ABORTED' && new URL(request.url()).origin === origin) return;
    violations.push(['failed request', request.url(), request.failure()?.errorText]);
  });
  page.on('response', (response) => {
    const path = new URL(response.url()).pathname;
    if (response.ok()) loaded.add(path);
    else if (!expected.get(path)?.has(response.status())) violations.push(['response', path, response.status()]);
  });
  page.on('pageerror', (error) => violations.push(['page error', error.message]));
  page.on('console', (message) => {
    if (message.type() !== 'error') return;
    const url = message.location().url;
    if (url.startsWith(origin + '/') && message.text().startsWith('Failed to load resource:') &&
        [...(expected.get(new URL(url).pathname) ?? [])].some((status) => message.text().includes(String(status)))) return;
    violations.push(['console error', message.text()]);
  });
  return {
    page, origin, aggregate, cloud, linked, posts, reads, decisions, loaded,
    async open(path = '/canvas') {
      const response = await page.goto(origin + path);
      assert.equal(response.status(), 200);
    },
    emit(event, data, path = '/v1/canvas/events') {
      assert.ok([...streams.values()].includes(path), 'Local SSE stream must be connected');
      for (const [response, url] of streams) {
        if (url === path) response.write('event: ' + event + '\ndata: ' + JSON.stringify(data) + '\n\n');
      }
    },
    expectStatus(path, status) {
      if (!expected.has(path)) expected.set(path, new Set());
      expected.get(path).add(status);
    },
    assertClean() { assert.deepEqual(violations, []); },
  };
}

const visible = (locator) => locator.waitFor({ state: 'visible' });
const hidden = (locator) => locator.waitFor({ state: 'hidden' });
const heading = (page, name) => page.getByRole('heading', { name, exact: true });
const button = (page, name) => page.getByRole('button', { name, exact: true });
const cardFor = (page, name) => page.locator('.approval-card').filter({ has: heading(page, name) });

test('hides project and Canvas controls when the server says there are no projects', async (t) => {
  const app = await fixture(t, { hasProjects: false });
  const { page } = app;
  await app.open();
  await visible(page.getByText('Nenhum projeto ou nó vinculado.'));
  assert.equal(await page.getByRole('combobox').count(), 0);
  assert.equal(await page.getByRole('button', { name: /Canvas|Tela inteira/ }).count(), 0);
  assert.equal(await page.getByRole('link', { name: /Canvas/ }).count(), 0);
  assert.equal(await page.locator('#canvas').isVisible(), false);

  app.assertClean();
});

test('switches Cloud and linked nodes in both directions and reveals live Canvas views', async (t) => {
  const app = await fixture(t);
  const { page, linked } = app;
  const stream = page.waitForResponse((response) => response.url().endsWith('/v1/canvas/events'));
  await app.open();
  await stream;
  const select = page.getByRole('combobox', { name: 'Projeto ou nó' });
  await visible(select);
  assert.deepEqual(await select.locator('optgroup').evaluateAll((groups) => groups.map((group) => group.label)),
    ['Arca Cloud', 'Nós vinculados']);
  assert.equal(await select.inputValue(), 'cloud:projeto-demo');
  await hidden(heading(page, 'Projeto demo'));
  await button(page, 'Abrir Canvas').click();
  await visible(heading(page, 'Projeto demo'));
  await visible(page.getByText('Em funcionamento', { exact: true }));
  await visible(page.getByText('Uso de memória', { exact: true }));
  await visible(page.getByText('2 de 8 GB em uso', { exact: true }));
  await visible(page.getByText('Site atualizado', { exact: true }));

  await select.selectOption('self-hosted:node-home');
  await visible(heading(page, 'Nó de demonstração'));
  await visible(page.getByText('O espaço livre está acabando.'));
  await visible(page.getByText('4 GB livres'));
  await button(page, 'Tela inteira').click();
  assert.equal(await page.locator('#workspace').getAttribute('data-mode'), 'fullscreen');
  await hidden(heading(page, 'Aprovações'));
  await button(page, 'Voltar à gaveta').click();
  assert.equal(await page.locator('#workspace').getAttribute('data-mode'), 'drawer');
  await visible(heading(page, 'Aprovações'));

  linked.services[0].status = 'running';
  linked.metrics[0].value = '8 GB livres';
  app.emit('aggregate', {});
  await visible(page.getByText('8 GB livres'));
  await visible(page.getByText('Em funcionamento', { exact: true }));
  app.emit('active-project', { kind: 'cloud', id: 'projeto-demo' });
  await visible(heading(page, 'Projeto demo'));
  assert.equal(await select.inputValue(), 'cloud:projeto-demo');
  await select.selectOption('self-hosted:node-home');
  await select.selectOption('cloud:projeto-demo');
  await visible(heading(page, 'Projeto demo'));

  app.aggregate.hasProjects = false;
  app.emit('aggregate', {});
  await visible(page.getByText('Nenhum projeto ou nó vinculado.'));
  await hidden(select);
  await hidden(heading(page, 'Projeto demo'));
  app.assertClean();
});

test('registers routine one-tap approvals and refusals with explicit diffs and a live badge', async (t) => {
  const app = await fixture(t, { cards: [
    approval('aprovar-demo'),
    approval('recusar-demo', { kind: 'Atualizar serviço' }),
  ] });
  const { page, origin } = app;
  await app.open();
  const first = cardFor(page, 'Aumentar espaço do projeto');
  const second = cardFor(page, 'Atualizar serviço');
  await visible(page.getByRole('button', { name: 'Aprovações 2' }));
  await visible(first.getByText('Antes', { exact: true }));
  await visible(first.getByText('10 GB', { exact: true }));
  await visible(first.getByText('Depois', { exact: true }));
  await visible(first.getByText('20 GB', { exact: true }));
  assert.match(await first.getByRole('timer').textContent(), /^Expira em \d+:\d{2}$/);
  await button(first, 'Aprovar').click();
  await visible(first.getByText('Aprovação registrada'));
  await visible(page.getByRole('button', { name: 'Aprovações 1' }));
  await button(second, 'Recusar').click();
  await visible(second.getByText('Solicitação recusada'));
  await visible(page.getByRole('button', { name: 'Aprovações 0' }));
  assert.deepEqual(app.posts, [
    { path: '/v1/approvals/aprovar-demo/decide', body: { decision: 'approve' }, type: 'application/json', origin },
    { path: '/v1/approvals/recusar-demo/decide', body: { decision: 'decline' }, type: 'application/json', origin },
  ]);
  app.assertClean();
});

test('requires Automagik ID for destructive and stale-session approvals and rejects hostile step-up URLs', async (t) => {
  const hostile = [
    'javascript:void(0)', 'https://evil.example/passkey', 'http://id.automagik.si/passkey',
    'https://id.automagik.si.evil.example/passkey', 'https://id.automagik.si@evil.example/passkey',
    'https://user@id.automagik.si/passkey', 'https://id.automagik.si:444/passkey',
  ];
  const app = await fixture(t, { cards: [
    approval('destrutiva-demo', { kind: 'Remover dados', destructive: true, stepUpUrl }),
    approval('sessao-demo', { kind: 'Atualizar serviço', stepUpRequired: true, stepUpUrl }),
    ...hostile.map((url, index) => approval('invalida-' + index, {
      kind: 'Confirmação indisponível ' + index, stepUpRequired: true, stepUpUrl: url,
    })),
  ] });
  const { page } = app;
  await app.open();
  const danger = cardFor(page, 'Remover dados');
  const stale = cardFor(page, 'Atualizar serviço');
  await visible(danger.getByText('Ação destrutiva'));
  assert.equal(await danger.getAttribute('data-tier'), 'danger');
  await visible(stale.getByText('Confirmação extra'));
  assert.equal(await stale.getAttribute('data-tier'), 'step-up');
  for (const card of [danger, stale]) {
    const confirm = card.getByRole('link', { name: 'Confirmar com chave de acesso' });
    assert.equal(await confirm.getAttribute('href'), stepUpUrl);
    assert.equal(await confirm.getAttribute('rel'), 'noreferrer');
    assert.equal(await button(card, 'Aprovar').count(), 0);
  }
  for (let index = 0; index < hostile.length; index += 1) {
    const card = cardFor(page, 'Confirmação indisponível ' + index);
    await visible(card.getByText('O link de confirmação está indisponível.'));
    assert.equal(await card.getByRole('link').count(), 0);
    assert.equal(await button(card, 'Aprovar').count(), 0);
  }
  assert.equal(app.posts.length, 0);
  await button(danger, 'Recusar').click();
  await visible(danger.getByText('Solicitação recusada'));
  assert.deepEqual(app.posts.map(({ body }) => body), [{ decision: 'decline' }]);
  app.assertClean();
});

test('keeps a dedicated approval actionable past 240 seconds and after an SSE re-ask', async (t) => {
  const id = 'tardia-demo';
  const card = approval(id, { returnTarget: '/ap/' + id + '/return' });
  const app = await fixture(t, { cards: [card], viewport: { width: 390, height: 844 } });
  const { page } = app;
  await page.clock.install();
  const query = '/v1/canvas/events?approvalId=' + id;
  const stream = page.waitForResponse((response) => response.url().endsWith(query));
  await app.open('/ap/' + id);
  await stream;
  await visible(heading(page, 'Revisar aprovação'));
  assert.equal(await page.getByRole('combobox').count(), 0);
  assert.equal(await page.getByRole('link', { name: 'Voltar ao WhatsApp' }).getAttribute('href'), card.returnTarget);
  const approve = button(page, 'Aprovar');
  await visible(approve);
  await page.clock.fastForward(241_000);
  assert.equal(await approve.isEnabled(), true);
  card.reaskedAt = new Date().toISOString();
  app.emit('approval', { id }, query);
  await visible(page.getByText('Sua decisão foi solicitada novamente.'));
  assert.equal(await approve.isEnabled(), true);
  await approve.click();
  await visible(page.getByText('Aprovação registrada'));
  assert.deepEqual(app.posts.map(({ body }) => body), [{ decision: 'approve' }]);
  app.assertClean();
});

test('shows terminal receipts for expired reads, actual countdown expiry, and a late 410 decision', async (t) => {
  const expired = approval('expirada-demo');
  const countdown = approval('contador-demo');
  const race = approval('corrida-demo');
  const app = await fixture(t, { cards: [expired, countdown, race] });
  const { page } = app;
  const expiredPath = '/v1/approvals/' + expired.id;
  app.reads.set(expired.id, { status: 410 });
  app.expectStatus(expiredPath, 410);
  await app.open('/ap/' + expired.id);
  await visible(page.getByText('Esta aprovação expirou.'));
  assert.equal(await button(page, 'Aprovar').count(), 0);

  await page.clock.install();
  await app.open('/ap/' + countdown.id);
  await visible(button(page, 'Aprovar'));
  await page.clock.fastForward(lookAhead + 1000);
  await visible(page.getByText('Esta aprovação expirou.'));
  assert.equal(await button(page, 'Recusar').count(), 0);
  assert.equal(app.posts.length, 0);
  await page.clock.setSystemTime(Date.now());

  app.decisions.set(race.id, { status: 410 });
  app.expectStatus('/v1/approvals/' + race.id + '/decide', 410);
  await app.open('/ap/' + race.id);
  await button(page, 'Aprovar').click();
  await visible(page.getByText('Esta aprovação expirou.'));
  assert.equal(await button(page, 'Aprovar').count(), 0);
  assert.equal(app.posts.length, 1);
  app.assertClean();
});

test('handles a 409 with a canonical decision or an already-decided receipt', async (t) => {
  const canonical = approval('canonico-demo');
  const generic = approval('generico-demo', { kind: 'Alterar limite' });
  const app = await fixture(t, { cards: [canonical, generic] });
  const { page } = app;
  app.decisions.set(canonical.id, { status: 409, body: { ...canonical, status: 'declined' } });
  app.decisions.set(generic.id, { status: 409 });
  for (const { id } of [canonical, generic]) app.expectStatus('/v1/approvals/' + id + '/decide', 409);
  await app.open();
  await button(cardFor(page, canonical.kind), 'Aprovar').click();
  await visible(page.getByText('Solicitação recusada'));
  await button(cardFor(page, generic.kind), 'Recusar').click();
  await visible(page.getByText('Esta solicitação já foi decidida.'));
  assert.equal(await button(page, 'Aprovar').count(), 0);
  assert.equal(app.posts.length, 2);
  app.assertClean();
});

test('uses the dedicated step-up link and refuses unscoped or external return targets', async (t) => {
  const id = 'revisar-demo';
  const card = approval(id, { destructive: true, stepUpUrl, returnTarget: 'https://evil.example/return' });
  const app = await fixture(t, { cards: [card] });
  const { page } = app;
  const query = '/v1/canvas/events?approvalId=' + id;
  const stream = page.waitForResponse((response) => response.url().endsWith(query));
  await app.open('/ap/' + id + '?returnTarget=/ap/' + id + '/return');
  await stream;
  assert.equal(await page.getByRole('link', { name: 'Confirmar com chave de acesso' }).getAttribute('href'), stepUpUrl);
  assert.equal(await page.getByRole('link', { name: 'Voltar ao WhatsApp' }).count(), 0);
  for (const returnTarget of ['javascript:void(0)', '//evil.example', '/ap/outro-demo/return',
    '/ap/' + id + '/return?next=https://evil.example', '/ap/' + id + '/return#extra']) {
    card.summary = returnTarget;
    card.returnTarget = returnTarget;
    app.emit('approval', { id }, query);
    await visible(page.getByText(returnTarget, { exact: true }));
    assert.equal(await page.getByRole('link', { name: 'Voltar ao WhatsApp' }).count(), 0);
  }
  await app.open('/ap/%ZZ');
  await visible(page.getByText('O link de aprovação é inválido.'));
  app.assertClean();
});

test('renders hostile project and approval payloads as inert text', async (t) => {
  const card = approval('texto-demo', {
    kind: markup, summary: markup, changes: [{ label: markup, before: markup, after: markup }],
  });
  const app = await fixture(t, { cards: [card] });
  const { page, cloud } = app;
  Object.assign(cloud, {
    name: markup,
    health: { status: markup, summary: markup },
    metrics: [{ label: markup, value: markup }],
    services: [{ name: markup, status: markup, detail: markup }],
    recentActions: [{ summary: markup }],
  });
  await app.open();
  await button(page, 'Abrir Canvas').click();
  assert.equal(await page.locator('#project-title').textContent(), markup);
  assert.equal(await page.locator('#health-summary').textContent(), markup);
  assert.equal(await page.locator('#resources dt').textContent(), markup);
  assert.equal(await page.locator('#services h3').textContent(), markup);
  assert.equal(await page.locator('#activity li').textContent(), markup);
  assert.equal(await page.locator('.approval-card h3').textContent(), markup);
  assert.equal(await page.locator('.change-list ins').textContent(), markup);
  assert.equal(await page.locator('main img, main script, main [onerror]').count(), 0);
  assert.equal(await page.title(), 'Arca · Projetos e aprovações');
  app.assertClean();
});

for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
  test('loads local assets and fits light and dark layouts at ' + viewport.width + '×' + viewport.height, async (t) => {
    const id = 'layout-demo';
    const long = 'Texto'.repeat(100);
    const app = await fixture(t, { viewport, cards: [approval(id, { summary: long })] });
    const { page } = app;
    app.cloud.name = long;
    const assertFits = async () => {
      const dimensions = await page.evaluate(() => ({
        viewport: document.documentElement.clientWidth,
        width: document.documentElement.scrollWidth,
        body: document.body.scrollWidth,
      }));
      assert.deepEqual(dimensions, { viewport: viewport.width, width: viewport.width, body: viewport.width });
    };

    await app.open();
    await button(page, 'Abrir Canvas').click();
    await visible(heading(page, long));
    await visible(cardFor(page, 'Aumentar espaço do projeto'));
    assert.equal(await page.locator('html').getAttribute('data-theme'), 'light');
    await assertFits();
    await button(page, 'Tema escuro').click();
    assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');
    await assertFits();
    await button(page, 'Tela inteira').click();
    await assertFits();
    await app.open('/ap/' + id);
    await visible(cardFor(page, 'Aumentar espaço do projeto'));
    assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');
    await assertFits();
    await button(page, 'Tema escuro').click();
    assert.equal(await page.locator('html').getAttribute('data-theme'), 'light');
    await assertFits();

    const fonts = await page.evaluate(async () => {
      await document.fonts.ready;
      return [...document.fonts].map(({ family, status }) => [family.replaceAll('"', ''), status]);
    });
    assert.deepEqual(fonts, [['Fredoka', 'loaded'], ['DM Sans', 'loaded']]);
    for (const path of [
      '/canvas/app.css', '/canvas/app.js', '/shared/tokens.css', '/shared/arca-ds.css',
      '/shared/fonts/fredoka-latin.woff2', '/shared/fonts/dm-sans-latin.woff2',
      '/shared/arca-ark/arca-ark-horizontal.svg',
    ]) assert.ok(app.loaded.has(path), path);
    app.assertClean();
  });
}
