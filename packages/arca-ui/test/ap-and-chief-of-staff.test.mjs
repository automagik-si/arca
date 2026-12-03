import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname } from 'node:path';
import { after, before, test } from 'node:test';
import { chromium } from 'playwright';

const dist = new URL('../dist/', import.meta.url);
const idOrigin = 'https://id.automagik.si';
const whatsapp = 'https://wa.me/5511999990000?text=Confirmado';
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const markup = '<img src="/untrusted.png" onerror="window.untrustedMarkup = true">';
const incidents = 'incident_diagnostics';
const migration = 'instance_move';
const pricing = 'pricing_margin';
const credits = 'ptax_credit_grant';
const mime = {
  '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.woff2': 'font/woff2',
};
const approval = (overrides = {}) => ({
  id: 'pedido', kind: 'Publicar atualização', summary: 'Ative mensagens de voz no projeto.',
  changes: [{ label: 'Mensagens de voz', before: 'Desativadas', after: 'Ativadas' }],
  status: 'pending', expiresAt: new Date(Date.now() + 600_000).toISOString(),
  destructive: false, stepUpRequired: false, returnTarget: whatsapp, ...overrides,
});
const proposal = (kind, overrides = {}) => ({
  id: kind, kind, state: kind === incidents ? 'read_only' : 'signature_required',
  ...(kind === pricing ? { overrideBelowCost: true } : {}),
  ...(kind === incidents ? {} : {
    expiresAt: new Date(Date.now() + 600_000).toISOString(),
    stepUpUrl: idOrigin + '/challenge/' + kind,
  }),
  spec: {
    root: 'card', elements: { card: { type: 'ChiefOfStaffProposalCard', props: {
      title: {
        [incidents]: 'Diagnóstico dos alertas', [migration]: 'Migração entre nós',
        [pricing]: 'Simulação de margem', [credits]: 'Proposta de crédito PTAX',
      }[kind],
      summary: 'Confira os dados do pedido.', proposal: 'Alteração proposta\nDetalhes da operação',
    } } },
  },
  ...overrides,
});
const json = (response, status, payload) => {
  response.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  response.end(JSON.stringify(payload));
};

let browser;
before(async () => {
  browser = await chromium.launch({ args: ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream'] });
});
after(async () => { await browser?.close(); });

async function fixture(t, options = {}) {
  const errors = [];
  const requests = [];
  const navigation = [];
  const proposals = new Map();
  const state = {
    approval: approval(), role: 'owner', issuedAt: Date.now(), reasks: 0, applied: 0,
    chat: (body) => ({ threadId: 'conversa', message: 'Revise o cartão.', proposal: proposal(body.message || incidents) }),
  };

  const server = createServer((request, response) => void handle(request, response).catch((error) => {
    errors.push(error);
    if (!response.headersSent) response.writeHead(500);
    response.end();
  }));
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = 'http://127.0.0.1:' + server.address().port;

  async function handle(request, response) {
    const { pathname } = new URL(request.url, origin);
    const method = request.method;
    let body;
    const key = request.headers['idempotency-key'];
    if (method === 'POST') {
      assert.equal(request.headers.origin, origin);
      assert.equal(request.headers['content-type'], 'application/json');
      assert.match(key, uuid);
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      body = JSON.parse(Buffer.concat(chunks).toString());
    }
    requests.push({ method, pathname, key, body });
    if (pathname === '/v1/approvals/pedido') {
      const result = state.readApproval?.() ?? [200, state.approval];
      return json(response, ...result);
    }
    if (pathname === '/ap/pedido/decide' && method === 'POST') {
      const { decision } = body;
      if (state.decide) {
        const result = state.decide(decision);
        if (result) return json(response, ...result);
      }
      assert.ok(decision === 'approve' || decision === 'decline');
      assert.equal(state.approval.status, 'pending');
      if (decision === 'approve') assert.ok(!state.approval.destructive && !state.approval.stepUpRequired);
      if (Date.now() - state.issuedAt > 240_000) {
        state.reasks++;
        state.approval.reaskedAt = new Date().toISOString();
      }
      state.approval.status = decision === 'approve' ? 'approved' : 'declined';
      return json(response, 200, state.approval);
    }
    if (pathname === '/admin/api/session') return json(response, 200, { data: { role: state.role } });
    if (pathname === '/admin/api/overview') return json(response, 200, { data: null });
    if (pathname === '/admin/api/chief-of-staff/chat' && method === 'POST') {
      const data = state.chat(body);
      const draft = data.proposal;
      if (draft && typeof draft.id === 'string') proposals.set(draft.id, draft);
      return json(response, 200, { data });
    }
    if (pathname.startsWith('/admin/api/chief-of-staff/proposals/') && method === 'GET') {
      const id = pathname.split('/').at(-1);
      const draft = proposals.get(id);
      return draft ? json(response, 200, { data: { threadId: 'conversa', proposal: draft } })
        : json(response, 404, { error: { code: 'NotFound' } });
    }
    if (pathname === '/admin/api/chief-of-staff/execute' && method === 'POST') {
      const draft = proposals.get(body.proposalId);
      assert.ok(draft, 'execution references a known proposal');
      assert.equal(draft.state, 'signed', 'execution follows verified signature');
      assert.deepEqual(body, {
        proposalId: draft.id, ...(draft.overrideBelowCost ? { overrideBelowCost: true } : {}),
      });
      if (state.execute) {
        const result = state.execute(draft, key);
        if (result) return json(response, ...result);
      }
      draft.state = 'executed';
      state.applied++;
      return json(response, 202, { data: { accepted: true } });
    }
    const filename = pathname === '/admin' ? 'admin/index.html'
      : pathname === '/ap/pedido' ? 'ap/index.html' : pathname.slice(1);
    assert.match(filename, /^(ap|admin|shared)\/[a-zA-Z0-9./-]+$/);
    assert.ok(!filename.includes('..'));
    const content = await readFile(new URL(filename, dist));
    response.writeHead(200, { 'Content-Type': mime[extname(filename)] });
    response.end(content);
  }

  const context = await browser.newContext(options);
  await context.route(idOrigin + '/**', async (route) => {
    const [, action, id] = new URL(route.request().url()).pathname.split('/');
    navigation.push({ action, id });
    if (action === 'challenge') {
      assert.ok(id === 'pedido' || proposals.has(id));
      return route.fulfill({ contentType: 'text/html', body: '<a href="/verified/' + id + '">Confirmar chave</a>' });
    }
    assert.equal(action, 'verified');
    if (id === 'pedido') state.approval.status = 'approved';
    else Object.assign(proposals.get(id), { state: 'signed', stepUpUrl: null });
    await route.fulfill({
      status: 302, headers: { Location: origin + (id === 'pedido' ? '/ap/pedido' : '/admin?chiefProposal=' + id) },
    });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(4_000);
  page.on('pageerror', (error) => errors.push(error));
  t.after(async () => {
    await context.close();
    await new Promise((resolve) => server.close(resolve));
    assert.deepEqual(errors, []);
  });
  return {
    page, origin, state, requests, navigation,
    open: (path = '/ap/pedido') => page.goto(origin + path),
    writes: (path) => requests.filter(({ method, pathname }) => method === 'POST' && pathname.endsWith(path)),
  };
}

const present = (locator) => locator.waitFor({ state: 'visible' });
const button = (page, name) => page.getByRole('button', { name, exact: true });
const link = (page, name) => page.getByRole('link', { name, exact: true });
const text = (page, value) => page.getByText(value, { exact: true });
const card = (page) => page.locator('[data-card-type="ApprovalCard"]');
const sidebarCard = (page) => page.locator('[data-card-type="ChiefOfStaffProposalCard"]');
const sidebar = (page) => page.getByRole('complementary', { name: 'Doctor · Chief of Staff' });
const toggle = (page) => button(page, 'Doctor · Chief of Staff');

async function openChief(mock) {
  await mock.open('/admin');
  await toggle(mock.page).click();
  await present(sidebar(mock.page));
}

async function chat(page, message) {
  await page.getByRole('textbox', { name: 'Mensagem para Doctor' }).fill(message);
  await button(page, 'Enviar').click();
}

async function verifyPasskey(page, name) {
  await link(page, name).click();
  assert.equal(new URL(page.url()).origin, idOrigin);
  await link(page, 'Confirmar chave').click();
}

test('focused approval fits mobile and desktop in light and dark using local assets', async (t) => {
  const { page, open, origin } = await fixture(t);
  const resources = [];
  page.on('request', (request) => resources.push(request.url()));
  for (const width of [375, 1440]) {
    for (const colorScheme of ['light', 'dark']) {
      await page.setViewportSize({ width, height: 800 });
      await page.emulateMedia({ colorScheme });
      await open();
      await present(button(page, 'Aprovar'));
      await page.evaluate(() => document.fonts.ready.then(() => true));
      assert.equal(await page.locator('html').getAttribute('data-theme'), colorScheme);
      assert.equal(await page.locator('html').getAttribute('lang'), 'pt-BR');
      assert.equal(await card(page).count(), 1);
      assert.equal(await page.locator('nav, header, footer, menu, [role="navigation"]').count(), 0);
      assert.equal(await page.getByRole('heading', { level: 1 }).textContent(), 'Publicar atualização');
      assert.equal(await link(page, 'Voltar ao WhatsApp').count(), 0);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth === innerWidth &&
        document.documentElement.scrollHeight === innerHeight));
      const bounds = await card(page).boundingBox();
      assert.ok(bounds.x > 0 && bounds.x + bounds.width < width && bounds.width <= 464);
    }
  }
  for (const url of resources) assert.equal(new URL(url).origin, origin);
  const assets = resources.map((url) => new URL(url).pathname);
  for (const asset of ['/shared/tokens.css', '/shared/arca-ds.css', '/shared/arca-ark/arca-ark-horizontal.svg',
    '/shared/fonts/dm-sans-latin.woff2', '/shared/fonts/fredoka-latin.woff2', '/ap/app.css', '/ap/app.js']) {
    assert.ok(assets.includes(asset), asset);
  }
});

test('routine approvals and refusals register with one tap and offer WhatsApp after the receipt', async (t) => {
  const mock = await fixture(t);
  const { page, state, writes } = mock;
  for (const [name, decision, receipt] of [
    ['Aprovar', 'approve', 'Aprovação registrada.'], ['Recusar', 'decline', 'Solicitação recusada.'],
  ]) {
    state.approval = approval();
    const count = writes('/decide').length;
    await mock.open();
    await present(button(page, name));
    assert.equal(writes('/decide').length, count);
    await button(page, name).click();
    await present(text(page, receipt));
    assert.equal(writes('/decide').length, count + 1);
    assert.deepEqual(writes('/decide').at(-1).body, { decision });
    assert.equal(await link(page, 'Voltar ao WhatsApp').getAttribute('href'), whatsapp);
    assert.equal(await button(page, name).count(), 0);
    assert.equal(await card(page).count(), 1);
  }
  assert.deepEqual(mock.navigation, []);
});

test('both destructive and stale approvals are red and require the Automagik ID round trip', async (t) => {
  const mock = await fixture(t);
  const { page, state, writes } = mock;
  for (const [destructive, stepUpRequired, tier, name] of [
    [true, false, 'danger', 'Confirmar exclusão com Automagik ID'],
    [false, true, 'step-up', 'Confirmar com Automagik ID'],
  ]) {
    state.approval = approval({ destructive, stepUpRequired, stepUpUrl: idOrigin + '/challenge/pedido' });
    await mock.open();
    await present(link(page, name));
    assert.equal(await card(page).getAttribute('data-tier'), tier);
    assert.equal(await card(page).evaluate((node) => getComputedStyle(node).borderTopColor), 'rgb(144, 4, 10)');
    assert.equal(await button(page, 'Aprovar').count(), 0);
    assert.equal(await link(page, 'Voltar ao WhatsApp').count(), 0);
    await verifyPasskey(page, name);
    await present(text(page, 'Aprovação registrada.'));
    assert.equal(await link(page, 'Voltar ao WhatsApp').getAttribute('href'), whatsapp);
  }
  assert.deepEqual(writes('/decide'), []);
  assert.deepEqual(mock.navigation.map(({ action }) => action), ['challenge', 'verified', 'challenge', 'verified']);
});

test('a routine card refreshes into step-up when biometric freshness lapses during the tap', async (t) => {
  const mock = await fixture(t);
  mock.state.decide = () => {
    Object.assign(mock.state.approval, { stepUpRequired: true, stepUpUrl: idOrigin + '/challenge/pedido' });
    return [403, { error: { code: 'StepUpRequired' } }];
  };
  await mock.open();
  await button(mock.page, 'Aprovar').click();
  await present(link(mock.page, 'Confirmar com Automagik ID'));
  assert.equal(await button(mock.page, 'Aprovar').count(), 0);
  assert.equal(mock.writes('/decide').length, 1);
  assert.equal(mock.state.approval.status, 'pending');
});

test('approval rejects hostile ID and WhatsApp URLs', async (t) => {
  const mock = await fixture(t);
  const { page, state } = mock;
  const hostile = (host) => [
    'http://' + host + '/challenge', 'https://' + host + '.example.com/a', '//' + host + '/a',
    'https://guest:secret@' + host + '/a', 'https://@' + host + '/a', 'https://' + host + ':443/a',
    'https://' + host + '/a\nb', 'https://' + host + '/a\\b', 'javascript:alert(1)',
    'https://' + host + '@example.com/a', 'https://example.com/?next=https://' + host + '/a',
  ];
  for (const stepUpUrl of hostile('id.automagik.si')) {
    state.approval = approval({ stepUpRequired: true, stepUpUrl });
    await mock.open();
    await present(text(page, 'O link de confirmação está indisponível.'));
    assert.equal(await page.locator('a[href]').count(), 0);
    assert.equal(await button(page, 'Aprovar').count(), 0);
  }
  for (const returnTarget of [...hostile('wa.me'), '/ap/pedido/return']) {
    state.approval = approval({ status: 'approved', returnTarget });
    await mock.open('/ap/pedido?returnTarget=' + encodeURIComponent(whatsapp));
    await present(text(page, 'Aprovação registrada.'));
    assert.equal(await page.locator('a[href]').count(), 0);
  }
  assert.deepEqual(mock.navigation, []);
  assert.deepEqual(mock.writes('/decide'), []);
});

test('late taps re-ask the same active approval and retry with the same key', async (t) => {
  const mock = await fixture(t);
  const { page, state, writes } = mock;
  state.issuedAt = Date.now() - 300_000;
  state.decide = () => {
    if (writes('/decide').length === 1) return [503, { error: { code: 'Unavailable' } }];
  };
  await mock.open();
  await button(page, 'Aprovar').click();
  await present(text(page, 'Não foi possível registrar sua decisão. Tente novamente.'));
  await button(page, 'Aprovar').click();
  await present(text(page, 'Aprovação registrada.'));
  assert.equal(state.reasks, 1);
  assert.equal(state.approval.id, 'pedido');
  assert.equal(writes('/decide').length, 2);
  assert.equal(writes('/decide')[0].key, writes('/decide')[1].key);
});

test('approval expiry, 409 conflicts and 410 responses produce terminal receipts', async (t) => {
  const mock = await fixture(t);
  const { page, state } = mock;
  for (const [status, body, receipt] of [
    [409, { error: { code: 'Conflict' } }, 'Esta solicitação já foi decidida.'],
    [409, approval({ status: 'declined' }), 'Solicitação recusada.'],
    [410, {}, 'Esta aprovação expirou.'],
  ]) {
    state.approval = approval();
    state.decide = () => [status, body];
    await mock.open();
    await button(page, 'Aprovar').click();
    await present(text(page, receipt));
    assert.equal(await link(page, 'Voltar ao WhatsApp').getAttribute('href'), whatsapp);
    assert.equal(await button(page, 'Recusar').count(), 0);
  }

  state.readApproval = () => [410, {}];
  await mock.open();
  await present(text(page, 'Esta aprovação expirou.'));
  assert.equal(await link(page, 'Voltar ao WhatsApp').count(), 0);

  state.readApproval = undefined;
  state.approval = approval({ expiresAt: new Date(Date.now() + 30_000).toISOString() });
  await page.clock.install();
  await mock.open();
  await present(button(page, 'Aprovar'));
  await page.clock.fastForward(31_000);
  await present(text(page, 'Esta aprovação expirou.'));
  assert.equal(await button(page, 'Aprovar').count(), 0);
  assert.equal(mock.writes('/decide').length, 3);
});

test('approval title, summary and diff render hostile display strings as text', async (t) => {
  const mock = await fixture(t);
  mock.state.approval = approval({
    kind: markup, summary: markup, changes: [{ label: markup, before: markup, after: markup }],
  });
  await mock.open();
  await present(button(mock.page, 'Aprovar'));
  assert.equal(await text(mock.page, markup).count(), 5);
  assert.equal(await mock.page.locator('img, [onerror]').count(), 0);
  assert.equal(await mock.page.evaluate(() => window.untrustedMarkup), undefined);
  assert.ok(!mock.requests.some(({ pathname }) => pathname === '/untrusted.png'));
});

test('Chief of Staff starts collapsed and fits the operator workspace on desktop and mobile', async (t) => {
  const mock = await fixture(t);
  const { page } = mock;
  await mock.open('/admin');
  await present(toggle(page));
  for (const width of [1440, 375]) {
    await page.setViewportSize({ width, height: 820 });
    assert.equal(await toggle(page).getAttribute('aria-expanded'), 'false');
    assert.equal(await sidebar(page).count(), 0);
    await toggle(page).click();
    await present(sidebar(page));
    assert.equal(await toggle(page).getAttribute('aria-expanded'), 'true');
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth === innerWidth));
    if (width === 1440) {
      const bounds = await sidebar(page).boundingBox();
      assert.equal(bounds.x + bounds.width, width);
      assert.ok(await page.getByRole('main').isVisible());
      await toggle(page).click();
    } else {
      await page.keyboard.press('Escape');
      assert.equal(await toggle(page).evaluate((element) => document.activeElement === element), true);
    }
    await sidebar(page).waitFor({ state: 'hidden' });
  }
  assert.ok(!mock.requests.some(({ pathname }) => pathname.includes('/chief-of-staff/')));
  mock.state.role = 'viewer';
  await mock.open('/admin?chiefProposal=instance_move');
  await present(text(page, 'Somente o proprietário pode acessar a administração.'));
  assert.equal(await toggle(page).count(), 0);
  assert.ok(!mock.requests.some(({ pathname }) => pathname.includes('/chief-of-staff/')));
});

test('incident diagnostics and margin simulations render read-only results', async (t) => {
  const mock = await fixture(t);
  mock.state.chat = (body) => ({ threadId: 'conversa', message: 'Confira os resultados.', proposal: proposal(body.message,
    body.message === pricing ? { state: 'read_only', stepUpUrl: null } : {},
  ) });
  await openChief(mock);
  await chat(mock.page, incidents);
  await present(text(mock.page, 'Somente leitura'));
  await chat(mock.page, pricing);
  await present(text(mock.page, 'Simulação de preços · Somente leitura'));
  await present(text(mock.page, 'OverrideBelowCost · Há preços abaixo do custo.'));
  assert.equal(await sidebarCard(mock.page).count(), 2);
  assert.equal(await link(mock.page, 'Assinar com Automagik ID').count(), 0);
  assert.equal(await button(mock.page, 'Publicar preços').count(), 0);
  assert.deepEqual(mock.writes('/execute'), []);
  assert.equal(mock.writes('/chat')[1].body.threadId, 'conversa');
});

for (const [kind, action] of [[migration, 'Executar migração'], [pricing, 'Publicar preços'], [credits, 'Conceder crédito PTAX']]) {
  test(action + ' requires an operator signature and an explicit execution click', async (t) => {
    const mock = await fixture(t);
    const { page, writes } = mock;
    await openChief(mock);
    await chat(page, kind);
    await present(link(page, 'Assinar com Automagik ID'));
    assert.equal(await sidebarCard(page).count(), 1);
    assert.equal(await button(page, action).count(), 0);
    assert.deepEqual(writes('/execute'), []);

    // A bookmarked continuation alone cannot unlock execution.
    await mock.open('/admin?chiefProposal=' + kind);
    await present(link(page, 'Assinar com Automagik ID'));
    assert.equal(await button(page, action).count(), 0);
    await verifyPasskey(page, 'Assinar com Automagik ID');
    await present(text(page, 'Assinatura do operador verificada.'));
    assert.deepEqual(writes('/execute'), []);
    if (kind === pricing) {
      await present(text(page, 'OverrideBelowCost · Há preços abaixo do custo.'));
      assert.ok(await button(page, action).isDisabled());
      await page.getByRole('checkbox', { name: 'Confirmo a publicação abaixo do custo.' }).check();
    }
    await button(page, action).click();
    await present(text(page, 'Execução registrada.'));
    assert.equal(writes('/execute').length, 1);
    assert.equal(mock.state.applied, 1);
    assert.equal(await button(page, action).count(), 0);
    await page.reload();
    await present(text(page, 'Execução registrada.'));
    assert.equal(writes('/execute').length, 1);
  });
}

test('Chief of Staff rejects malformed specs, forged signed drafts and unsafe signature URLs', async (t) => {
  const mock = await fixture(t);
  const { page, state, writes } = mock;
  const cases = [
    (draft) => { draft.spec.elements.card.type = 'UnknownCard'; },
    (draft) => { draft.spec.elements.card.type = 'ApprovalCard'; },
    (draft) => { draft.spec.elements.card.props.onPress = 'execute'; },
    (draft) => { draft.spec.elements.card.props.title = ['invalid']; },
    (draft) => { draft.spec.elements.card.children = ['card']; },
    (draft) => { draft.spec.elements.card.children = null; },
    (draft) => { draft.spec.elements.extra = { type: 'ChiefOfStaffProposalCard', props: {} }; },
    (draft) => { draft.spec.root = 'missing'; },
    (draft) => { draft.kind = 'unknown_action'; },
    (draft) => { draft.state = 'signed'; draft.stepUpUrl = null; },
    (draft) => { draft.expiresAt = 'unknown'; },
  ];
  await openChief(mock);
  for (const [index, corrupt] of cases.entries()) {
    state.chat = () => {
      const draft = proposal(migration);
      corrupt(draft);
      return { threadId: 'conversa', message: '', proposal: draft };
    };
    await chat(page, 'Ver proposta ' + index);
    await present(text(page, 'O cartão da proposta é inválido ou incompatível.').nth(index));
    assert.equal(await sidebarCard(page).count(), 0);
    assert.equal(await link(page, 'Assinar com Automagik ID').count(), 0);
    assert.equal(await button(page, 'Executar migração').count(), 0);
  }
  for (const stepUpUrl of [
    'https://id.automagik.si.example.com/confirm', 'http://id.automagik.si/confirm',
    'javascript:alert(1)', 'https://user@id.automagik.si/confirm',
  ]) {
    state.chat = () => ({
      threadId: 'conversa', message: '', proposal: proposal(migration, { stepUpUrl }),
    });
    await Promise.all([
      page.waitForResponse((response) => response.url().endsWith('/chief-of-staff/chat')),
      chat(page, 'Revisar link'),
    ]);
    await present(text(page, 'O link de assinatura está indisponível.'));
    assert.equal(await link(page, 'Assinar com Automagik ID').count(), 0);
    assert.equal(await button(page, 'Executar migração').count(), 0);
  }
  assert.deepEqual(writes('/execute'), []);
  assert.deepEqual(mock.navigation, []);
});

test('Chief of Staff renders markup as text in messages and proposals', async (t) => {
  const mock = await fixture(t);
  mock.state.chat = () => {
    const draft = proposal(incidents);
    draft.spec.elements.card.props.summary = markup;
    return { threadId: 'conversa', message: markup, proposal: draft };
  };
  await openChief(mock);
  await chat(mock.page, markup);
  await present(text(mock.page, 'Somente leitura'));
  assert.equal(await sidebar(mock.page).getByText(markup, { exact: true }).count(), 3);
  assert.equal(await mock.page.locator('img, [onerror]').count(), 0);
  assert.equal(await mock.page.evaluate(() => window.untrustedMarkup), undefined);
  assert.ok(!mock.requests.some(({ pathname }) => pathname === '/untrusted.png'));
});

test('execution retries with one key and locks the proposal when the service rejects the signature', async (t) => {
  const mock = await fixture(t);
  mock.state.execute = () => mock.writes('/execute').length === 1
    ? [503, { error: { code: 'Unavailable' } }] : [403, { error: { code: 'StepUpRequired' } }];
  await openChief(mock);
  await chat(mock.page, migration);
  await verifyPasskey(mock.page, 'Assinar com Automagik ID');
  const execute = button(mock.page, 'Executar migração');
  await execute.click();
  await present(text(mock.page, 'Não foi possível confirmar a execução. Tente novamente.'));
  await execute.click();
  await present(text(mock.page, 'A proposta não pode ser executada. Solicite uma nova proposta.'));
  const writes = mock.writes('/execute');
  assert.equal(writes.length, 2);
  assert.equal(writes[0].key, writes[1].key);
  assert.equal(await execute.count(), 0);
  assert.equal(mock.state.applied, 0);
});

test('voice is sent to the same-origin composer only after explicit submit', async (t) => {
  const mock = await fixture(t, { permissions: ['microphone'] });
  const { page } = mock;
  await page.addInitScript(() => {
    window.MediaRecorder = class extends window.MediaRecorder {
      constructor(stream) {
        super(stream);
        window.chiefVoiceTracks = stream.getTracks();
        this.addEventListener('dataavailable', ({ data }) => {
          if (data.size) window.chiefVoiceHasData = true;
        });
      }
    };
  });
  await openChief(mock);
  await button(page, 'Gravar áudio').click();
  const stop = button(page, 'Parar gravação');
  await present(stop);
  assert.ok(await button(page, 'Enviar').isDisabled());
  await page.waitForFunction(() => window.chiefVoiceHasData);
  await stop.click();
  await present(text(page, 'Áudio pronto para enviar.'));
  assert.deepEqual(mock.writes('/chat'), []);
  await button(page, 'Enviar').click();
  await present(text(page, 'Somente leitura'));
  const [write] = mock.writes('/chat');
  assert.deepEqual(Object.keys(write.body), ['audio']);
  assert.match(write.body.audio.mimeType, /^audio\//);
  assert.ok(Buffer.from(write.body.audio.data, 'base64').length > 0);

  await button(page, 'Gravar áudio').click();
  await present(stop);
  await toggle(page).click();
  await page.waitForFunction(() => window.chiefVoiceTracks.every((track) => track.readyState === 'ended'));
  assert.equal(mock.writes('/chat').length, 1);
});

test('text composer stays usable when microphone recording is unavailable', async (t) => {
  const mock = await fixture(t);
  await mock.page.addInitScript(() => { window.MediaRecorder = undefined; });
  await openChief(mock);
  await button(mock.page, 'Gravar áudio').click();
  await present(text(mock.page, 'O microfone está indisponível. Você pode escrever sua mensagem.'));
  await chat(mock.page, incidents);
  await present(text(mock.page, 'Somente leitura'));
  assert.deepEqual(mock.writes('/chat')[0].body, { message: incidents });
});
