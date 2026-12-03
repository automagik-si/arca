import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { extname } from 'node:path';
import { after, before, test } from 'node:test';
import { chromium } from 'playwright';

const origin = 'https://arca.example';
const dist = new URL('../dist/', import.meta.url);
const allowedPath = '/ir/valid-demo.signature';
const markup = '<img src="/untrusted.png" onerror="window.untrustedMarkup = true">';
const canary = 'private@example.test';
const publicSnapshot = {
  nodes: { online: 8, total: 10 },
  capacity: { vcpu: 256 },
  sustainability: { breakEvenPercent: 74.5 },
  circuit: { partnerNodes: 3, partnerVcpu: 96 },
};
const finance = { currency: 'BRL', opexMinor: 983000, arrMinor: 21200000 };
const circuitSnapshot = {
  currency: 'BRL', costPerVcpuMinor: 320, partnerNodes: 3, partnerVcpu: 96, partnerCostDeltaMinor: -85,
  breakEvenPercent: 74.5,
  revenueSplit: {
    cloudCredit: { amountMinor: 17400, percent: 17.4 },
    payout: { amountMinor: 10600, percent: 10.6 },
    expansionFund: { amountMinor: 8000, percent: 8 },
  },
};
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const mime = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript',
  '.png': 'image/png', '.svg': 'image/svg+xml', '.woff2': 'font/woff2',
};
const paths = {
  circuit: '/admin/api/economy/circuit', links: '/admin/api/investor-links', chat: '/admin/api/chief-of-staff/chat',
};
const json = (route, body, status = 200) => route.fulfill({
  status, json: body, headers: { 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' },
});
const unavailable = { error: { code: 'Unavailable', message: markup } };
const denied = { error: { code: 'Forbidden', message: 'Acesso negado.' } };
const present = (locator) => locator.waitFor({ state: 'visible', timeout: 5000 });
const absent = (locator) => locator.waitFor({ state: 'hidden', timeout: 5000 });
const text = (page, value) => page.getByText(value, { exact: true });
const button = (page, value) => page.getByRole('button', { name: value, exact: true });

let browser;
before(async () => { browser = await chromium.launch(); });
after(async () => { await browser?.close(); });

async function fixture(t, { owner = false, ...options } = {}) {
  const context = await browser.newContext(options);
  if (owner) await context.addCookies([{ name: 'test_session', value: 'owner', url: origin }]);
  const page = await context.newPage();
  const requests = [];
  const pageErrors = [];
  const unexpected = [];
  const routingErrors = [];
  const links = new Map();
  const state = {
    public: structuredClone(publicSnapshot),
    investor: { data: { public: structuredClone(publicSnapshot), finance } },
    circuit: structuredClone(circuitSnapshot),
    links,
    mintUrl: origin + allowedPath,
    revoked: new Set(),
  };
  page.on('pageerror', (error) => pageErrors.push(error.message));
  await context.route('**/*', async (route) => {
    try {
      const request = route.request();
      const url = new URL(request.url());
      const { pathname } = url;
      if (url.origin !== origin) {
        unexpected.push(url.href);
        return await route.abort();
      }
      const method = request.method();
      const headers = await request.allHeaders();
      const body = request.postDataJSON();
      const call = { method, pathname, headers, body };
      requests.push(call);
      if (pathname === '/open.json') {
        assert.equal(headers.cookie, undefined);
        assert.equal(headers.referer, undefined);
        return await json(route, state.public, state.publicStatus ?? 200);
      }
      const irDocument = /^\/ir\/[^/]+$/.test(pathname);
      const irData = /^\/ir\/[^/]+\/data\.json$/.test(pathname);
      const activeLink = (path) => path === allowedPath && !state.revoked.has(path);
      if (irData) {
        assert.equal(headers.cookie, undefined);
        assert.equal(headers.referer, undefined);
        assert.equal(url.search, '');
        const path = pathname.slice(0, -'/data.json'.length);
        const valid = activeLink(path);
        return await json(route, valid ? state.investor : state.denied ?? denied, valid ? state.investorStatus ?? 200 : 403);
      }
      if (pathname === '/admin/api/session') {
        if (!owner) return await json(route, denied, 403);
        return await json(route, { data: { role: 'owner' } });
      }
      if (pathname.startsWith('/admin/api/')) {
        assert.match(headers.cookie ?? '', /test_session=owner/);
        if (method !== 'GET') {
          assert.equal(headers.origin, origin);
          assert.equal(headers['content-type'], 'application/json');
          assert.match(headers['idempotency-key'], uuid);
        }
        if (pathname === '/admin/api/overview') return await json(route, { data: null });
        if (pathname === '/admin/api/nodes') return await json(route, { data: { items: [] } });
        if (pathname === '/admin/api/nodes/pair' && method === 'POST') {
          state.circuit = {
            ...state.circuit, costPerVcpuMinor: 240, partnerNodes: 4, partnerVcpu: 144,
            partnerCostDeltaMinor: -165, breakEvenPercent: 103.5,
            revenueSplit: {
              cloudCredit: { amountMinor: 21000, percent: 21 },
              payout: { amountMinor: 16000, percent: 16 },
              expansionFund: { amountMinor: 10000, percent: 10 },
            },
          };
          return await json(route, { data: { accepted: true } });
        }
        if (pathname === paths.circuit && method === 'GET') {
          return await json(route, state.circuitStatus ? unavailable : { data: state.circuit }, state.circuitStatus ?? 200);
        }
        if (pathname === paths.links && method === 'GET') return await json(route, { data: { items: [...links.values()] } });
        if (pathname === paths.links && method === 'POST') {
          if (state.mintStatus) return await json(route, unavailable, state.mintStatus);
          const record = { id: 'link-' + (links.size + 1), url: state.mintUrl,
            expiresAt: state.mintExpiresAt ?? new Date(Date.now() + body.expiresInHours * 3_600_000).toISOString(), status: 'active' };
          links.set(record.id, record);
          return await json(route, { data: record }, 201);
        }
        if (pathname === paths.links && method === 'DELETE') {
          const record = links.get(body.id);
          assert.ok(record);
          if (state.revokeStatus) return await json(route, unavailable, state.revokeStatus);
          state.revoked.add(new URL(record.url).pathname);
          links.set(record.id, { ...record, status: 'revoked', url: undefined });
          return await json(route, { data: { revoked: true } });
        }
        if (pathname === paths.chat && method === 'POST') {
          if (state.chatStatus) return await json(route, unavailable, state.chatStatus);
          return await json(route, { data: { threadId: 'summary', message: canary, proposal: state.proposal ?? {
            id: 'summary', kind: 'build_in_public_summary', state: 'read_only',
            spec: { root: 'card', elements: { card: { type: 'ChiefOfStaffProposalCard', props: {
              title: 'Resumo semanal da Arca', summary: 'Oito nós online nesta semana.', description: markup,
            } } } },
          } } });
        }
      }
      const file = pathname === '/open' || irDocument ? 'open/index.html'
        : pathname === '/admin' ? 'admin/index.html'
        : /^\/(?:open|admin)\/app\.(?:css|js)$|^\/shared\/[\w./-]+$/.test(pathname) && !pathname.includes('..')
          ? pathname.slice(1) : null;
      if (!file) {
        unexpected.push(pathname);
        return await route.abort();
      }
      return await route.fulfill({
        status: irDocument && !activeLink(pathname) ? 403 : 200,
        body: await readFile(new URL(file, dist)),
        contentType: mime[extname(file)],
        headers: { 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' },
      });
    } catch (error) {
      routingErrors.push(error.message);
      await route.abort().catch(() => {});
    }
  });
  t.after(async () => {
    await context.close();
    assert.deepEqual(routingErrors, []);
    assert.deepEqual(unexpected, []);
    assert.deepEqual(pageErrors, []);
  });
  return { context, page, state, requests, open: (path) => page.goto(origin + path) };
}

async function adminTab(f, name) {
  await f.open('/admin');
  await button(f.page, name).click();
  assert.equal(await button(f.page, name).getAttribute('aria-current'), 'page');
}

async function noOverflow(page) {
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true);
}

for (const [name, viewport] of [
  ['desktop', { width: 1440, height: 900 }],
  ['mobile', { width: 360, height: 800 }],
]) {
  for (const colorScheme of ['light', 'dark']) {
    test('public transparency loads without a session on ' + name + ' in ' + colorScheme, async (t) => {
      const f = await fixture(t, { viewport, colorScheme });
      const { page } = f;
      assert.equal((await f.open('/open')).status(), 200);
      await present(page.getByRole('heading', { name: 'Transparência da Arca' }));
      await present(text(page, '256 vCPUs'));
      await present(text(page, '74,5%'));
      await present(text(page, '96 vCPUs'));
      assert.equal(await page.locator('html').getAttribute('lang'), 'pt-BR');
      assert.equal(await page.locator('html').getAttribute('data-theme'), colorScheme);
      assert.equal(await page.getByRole('progressbar', { name: 'Progresso até cobrir os custos' }).getAttribute('value'), '74.5');
      await noOverflow(page);
      await page.evaluate(() => document.fonts.ready);
      const assets = f.requests.map(({ pathname }) => pathname);
      for (const path of ['/open/app.js', '/open/app.css', '/shared/tokens.css', '/shared/arca-ds.css',
        '/shared/arca-ark/arca-ark-horizontal.svg', '/shared/fonts/fredoka-latin.woff2', '/shared/fonts/dm-sans-latin.woff2']) {
        assert.ok(assets.includes(path), 'expected local asset ' + path);
      }
      assert.deepEqual(await f.context.cookies(), []);
      assert.deepEqual(assets.filter((path) => path.endsWith('.json')), ['/open.json']);
      await button(page, 'Tema escuro').click();
      assert.equal(await page.locator('html').getAttribute('data-theme'), colorScheme === 'light' ? 'dark' : 'light');
    });
  }
}

test('public projection hides private and hostile fields at every level and rejects malformed authorized values', async (t) => {
  const f = await fixture(t, { owner: true });
  const { page, state } = f;
  state.public = { ...publicSnapshot, customer: canary, markup, finance, nodes: { ...publicSnapshot.nodes, hostname: canary } };
  await f.open('/open');
  await present(text(page, '256 vCPUs'));
  assert.doesNotMatch(await page.locator('body').textContent(), /private@example|untrusted|Opex|ARR/);
  assert.equal(await page.locator('img').count(), 0);
  assert.equal(await page.evaluate(() => window.untrustedMarkup), undefined);
  state.public.nodes.online = markup;
  await page.reload();
  await present(page.getByRole('heading', { name: 'Falha ao carregar' }));
  assert.equal(await text(page, '256 vCPUs').count(), 0);
  state.public = null;
  await button(page, 'Tentar novamente').click();
  await present(page.getByRole('heading', { name: 'Indicadores indisponíveis' }));
  state.public = publicSnapshot;
  await button(page, 'Tentar novamente').click();
  await present(text(page, '256 vCPUs'));
});

test('valid investor links show real Opex and ARR with the public aggregates without sending session or referrer', async (t) => {
  const f = await fixture(t, { viewport: { width: 360, height: 800 }, colorScheme: 'dark', owner: true });
  const { page } = f;
  assert.equal((await f.open(allowedPath + '?ref=discard#ignore')).status(), 200);
  await present(page.getByRole('heading', { name: 'Sala de investidores' }));
  await present(text(page, 'Opex real'));
  await present(text(page, 'ARR'));
  await present(text(page, 'R$ 9.830,00'));
  await present(text(page, 'R$ 212.000,00'));
  await present(text(page, '256 vCPUs'));
  await noOverflow(page);
  assert.deepEqual(f.requests.filter(({ pathname }) => pathname.endsWith('.json')).map(({ pathname }) => pathname),
    [allowedPath + '/data.json']);
  assert.doesNotMatch(await page.locator('body').textContent(), /valid-demo\.signature/);
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
  assert.equal(await text(page, 'Opex real').count(), 0);
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })));
  await present(text(page, 'Opex real'));
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
  f.state.revoked.add(allowedPath);
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })));
  await present(page.getByRole('heading', { name: 'Acesso negado' }));
  assert.equal(await text(page, 'Opex real').count(), 0);
});

for (const token of ['expired-demo.signature', 'tampered-demo.signature', 'revoked-demo.signature']) {
  test('the investor page and data enforce the same clean refusal for ' + token.split('-')[0] + ' links', async (t) => {
    const f = await fixture(t);
    const { page, state } = f;
    state.denied = { ...denied, error: { code: 'Forbidden', message: token + markup }, data: state.investor.data };
    assert.equal((await f.open('/ir/' + token)).status(), 403);
    await present(page.getByRole('heading', { name: 'Acesso negado' }));
    assert.equal(await page.getByRole('link', { name: 'Ir para Transparência' }).getAttribute('href'), '/open');
    const body = await page.locator('body').textContent();
    assert.ok(!body.includes(token));
    assert.doesNotMatch(body, /untrusted|Opex|ARR|vCPUs/);
    assert.equal(await f.requests.filter(({ pathname }) => pathname === '/ir/' + token + '/data.json').length, 1);
    assert.equal(await f.requests.filter(({ pathname }) => pathname === '/open.json').length, 0);
  });
}

test('investor views render neither half of an incomplete successful response', async (t) => {
  const f = await fixture(t);
  f.state.investor.data.public.nodes.online = markup;
  await f.open(allowedPath);
  await present(f.page.getByRole('heading', { name: 'Falha ao carregar' }));
  assert.doesNotMatch(await f.page.locator('#open-content').textContent(), /untrusted|Opex|ARR|vCPUs/);
  f.state.investor = { data: { public: publicSnapshot, finance: { ...finance, arrMinor: markup } } };
  await button(f.page, 'Tentar novamente').click();
  await present(f.page.getByRole('heading', { name: 'Falha ao carregar' }));
  assert.doesNotMatch(await f.page.locator('#open-content').textContent(), /untrusted|Opex|ARR|vCPUs/);
});

test('economy shows authoritative partner costs and split after pairing and refreshes while the tab is open', async (t) => {
  const f = await fixture(t, { owner: true, viewport: { width: 390, height: 844 } });
  const { page, state, requests } = f;
  await page.clock.install();
  await adminTab(f, 'Custos & Circuito');
  await present(text(page, 'Custo por vCPU'));
  await present(text(page, 'R$ 3,20'));
  await present(text(page, '96 vCPUs de parceiros'));
  await present(text(page, '-R$ 0,85'));
  await present(text(page, 'R$ 174,00 · 17,4%'));
  await present(text(page, 'R$ 106,00 · 10,6%'));
  await present(text(page, 'R$ 80,00 · 8%'));
  await noOverflow(page);

  state.circuitStatus = 503;
  await page.clock.fastForward(15_001);
  await present(text(page, 'Não foi possível atualizar o circuito. Exibindo a última leitura.'));
  assert.equal(await text(page, 'R$ 3,20').count(), 1);
  state.circuitStatus = undefined;
  state.circuit.costPerVcpuMinor = 305;
  await page.clock.fastForward(15_001);
  await present(text(page, 'R$ 3,05'));
  await absent(text(page, 'Não foi possível atualizar o circuito. Exibindo a última leitura.'));

  await button(page, 'Nós').click();
  await button(page, 'Parear nó').click();
  await page.getByLabel('Link de pareamento').fill('pair-demo');
  await page.getByRole('dialog').getByRole('button', { name: 'Parear', exact: true }).click();
  await present(text(page, 'Pareamento solicitado.'));
  const before = requests.filter(({ pathname }) => pathname === paths.circuit).length;
  await page.clock.fastForward(45_000);
  assert.equal(requests.filter(({ pathname }) => pathname === paths.circuit).length, before);

  await button(page, 'Custos & Circuito').click();
  await present(text(page, 'R$ 2,40'));
  await present(text(page, '144 vCPUs de parceiros'));
  await present(text(page, 'R$ 210,00 · 21%'));
  await present(text(page, 'R$ 160,00 · 16%'));
  await present(text(page, 'R$ 100,00 · 10%'));
  await present(text(page, '103,5%'));
  assert.equal(await page.getByRole('progressbar', { name: 'Progresso até o equilíbrio' }).getAttribute('value'), '100');
});

test('public preview uses the same projection and can retry independently of investor links', async (t) => {
  const f = await fixture(t, { owner: true, viewport: { width: 390, height: 844 }, colorScheme: 'dark' });
  const { page, state } = f;
  state.public = unavailable;
  state.publicStatus = 503;
  await adminTab(f, 'Público / IR');
  await present(text(page, 'Não foi possível carregar os indicadores públicos.'));
  await present(button(page, 'Emitir link'));
  assert.equal(await page.getByRole('link', { name: 'Abrir página pública' }).getAttribute('href'), '/open');
  state.public = { ...publicSnapshot, private: canary, finance };
  state.publicStatus = 200;
  await button(page, 'Recarregar prévia').click();
  await present(text(page, '256 vCPUs'));
  assert.doesNotMatch(await page.locator('#content').textContent(), /private@example|Opex|ARR|untrusted/);
  await noOverflow(page);
});

test('owner can issue, copy and revoke a link with stable retry keys and an explicit confirmation', async (t) => {
  const f = await fixture(t, { owner: true, permissions: ['clipboard-read', 'clipboard-write'] });
  const { page, state, requests } = f;
  await adminTab(f, 'Público / IR');
  await page.getByLabel('Validade do link').selectOption('1');
  state.mintStatus = 503;
  await button(page, 'Emitir link').click();
  await present(text(page, 'Não foi possível confirmar a emissão. Tente novamente.'));
  state.mintStatus = undefined;
  await button(page, 'Emitir link').click();
  await present(text(page, 'Link de investidor emitido.'));
  const posts = requests.filter(({ pathname, method }) => pathname === paths.links && method === 'POST');
  assert.equal(posts.length, 2);
  assert.deepEqual(posts.map(({ body }) => body), [{ expiresInHours: 1 }, { expiresInHours: 1 }]);
  assert.equal(posts[0].headers['idempotency-key'], posts[1].headers['idempotency-key']);
  assert.doesNotMatch(await page.locator('#content').textContent(), /valid-demo\.signature/);
  await button(page, 'Copiar link').click();
  await present(text(page, 'Link de investidor copiado.'));
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), origin + allowedPath);

  await button(page, 'Revogar').click();
  const dialog = page.getByRole('dialog', { name: 'Revogar link de investidor' });
  await present(dialog);
  assert.equal(requests.filter(({ method }) => method === 'DELETE').length, 0);
  await button(dialog, 'Cancelar').click();
  await absent(dialog);
  await button(page, 'Revogar').click();
  state.revokeStatus = 503;
  await button(dialog, 'Revogar link').click();
  await present(text(dialog, 'Não foi possível concluir a ação. Tente novamente.'));
  state.revokeStatus = undefined;
  await button(dialog, 'Revogar link').click();
  await present(text(page, 'Link de investidor revogado.'));
  const deletes = requests.filter(({ method }) => method === 'DELETE');
  assert.equal(deletes.length, 2);
  assert.deepEqual(deletes.map(({ body }) => body), [{ id: 'link-1' }, { id: 'link-1' }]);
  assert.equal(deletes[0].headers['idempotency-key'], deletes[1].headers['idempotency-key']);
  await present(text(page, 'Revogado'));
  assert.equal(await button(page, 'Copiar link').count(), 0);
  assert.equal((await f.open(allowedPath)).status(), 403);
  await present(page.getByRole('heading', { name: 'Acesso negado' }));
});

test('unsafe returned URLs from both list and issuance never become copyable or navigable', async (t) => {
  const f = await fixture(t, { owner: true });
  const { page, state } = f;
  const unsafe = [
    'http://arca.example/ir/demo', 'https://other.example/ir/demo', 'https://arca.example:444/ir/demo',
    'https://user:pass@arca.example/ir/demo', 'https://@arca.example/ir/demo', '//arca.example/ir/demo',
    '/ir/demo', origin + '/elsewhere/demo', origin + '/ir/demo/', origin + '/ir/demo/data.json',
    origin + '/ir/../ir/demo', origin + '/ir/%2e%2e/ir/demo', origin + '/ir/de%6do',
    origin + '/ir/demo?value=unsafe', origin + '/ir/demo#unsafe', origin + '/ir/demo\\other',
    origin + '/ir/demo\n', 'javascript:window.untrustedMarkup=true',
  ];
  for (const [index, url] of unsafe.entries()) {
    const id = 'prior-' + index;
    state.links.set(id, { id, url, status: 'active', expiresAt: new Date(Date.now() + 3_600_000).toISOString() });
  }
  state.mintUrl = 'https://user:pass@arca.example/ir/unsafe-demo';
  await adminTab(f, 'Público / IR');
  await present(page.getByRole('table', { name: 'Links de investidor' }));
  assert.equal(await button(page, 'Copiar link').count(), 0);
  await button(page, 'Emitir link').click();
  await present(text(page, 'O link emitido não está disponível para cópia.'));
  assert.equal(await button(page, 'Revogar').count(), unsafe.length + 1);
  assert.equal(await button(page, 'Copiar link').count(), 0);
  assert.deepEqual(await page.locator('#content a').evaluateAll((nodes) => nodes.map((node) => node.getAttribute('href'))), ['/open']);
  assert.doesNotMatch(await page.locator('#content').textContent(), /unsafe-demo|user:pass|other\.example/);
});

test('copy fallback exposes only a validated URL and closes when the link expires', async (t) => {
  const f = await fixture(t, { owner: true });
  const { page, state } = f;
  const now = Date.now();
  state.mintExpiresAt = new Date(now + 60_000).toISOString();
  await page.clock.install({ time: now });
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: async () => { throw new Error('Denied'); } } });
  });
  await adminTab(f, 'Público / IR');
  await button(page, 'Emitir link').click();
  await button(page, 'Copiar link').click();
  const address = page.getByRole('textbox', { name: 'Endereço do investidor' });
  await present(address);
  assert.equal(await address.inputValue(), origin + allowedPath);
  await page.clock.fastForward(61_000);
  await present(text(page, 'Expirado'));
  assert.equal(await address.count(), 0);
  assert.equal(await button(page, 'Copiar link').count(), 0);
  assert.equal(await button(page, 'Revogar').count(), 0);
});

test('Build in Public runs the dedicated weekly action with read-only catalog rendering', async (t) => {
  const f = await fixture(t, { owner: true });
  const { page, state, requests } = f;
  await adminTab(f, 'Público / IR');
  state.chatStatus = 503;
  await button(page, 'Gerar resumo semanal').click();
  await present(text(page, 'Não foi possível gerar o resumo. Tente novamente.'));
  const composer = page.getByRole('textbox', { name: 'Mensagem para Doctor' });
  await composer.fill('Rascunho');
  state.chatStatus = undefined;
  await button(page, 'Gerar resumo semanal').click();
  const drawer = page.getByRole('complementary', { name: 'Doctor · Chief of Staff' });
  await present(drawer.getByRole('heading', { name: 'Resumo semanal da Arca' }));
  await present(text(drawer, 'Oito nós online nesta semana.'));
  await present(text(drawer, markup));
  await present(text(drawer, 'Somente leitura'));
  assert.equal(await composer.inputValue(), 'Rascunho');
  assert.equal(await drawer.getByRole('link').count(), 0);
  assert.doesNotMatch(await drawer.textContent(), /private@example/);
  const calls = requests.filter(({ pathname }) => pathname === paths.chat);
  assert.deepEqual(calls.map(({ body }) => body), [
    { action: 'build_in_public_summary' }, { action: 'build_in_public_summary' },
  ]);
  assert.equal(calls[0].headers['idempotency-key'], calls[1].headers['idempotency-key']);
});

test('a weekly action cannot render a proposal that requests a signature', async (t) => {
  const f = await fixture(t, { owner: true });
  f.state.proposal = {
    id: 'bad-summary', kind: 'build_in_public_summary', state: 'signature_required',
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(), stepUpUrl: origin + '/confirm',
    spec: { root: 'card', elements: { card: { type: 'ChiefOfStaffProposalCard', props: {
      title: 'Resumo impróprio', summary: 'Solicita assinatura.',
    } } } },
  };
  await adminTab(f, 'Público / IR');
  await button(f.page, 'Gerar resumo semanal').click();
  await present(text(f.page, 'Não foi possível gerar o resumo. Tente novamente.'));
  assert.equal(await f.page.locator('#chief-history').textContent(), '');
});

test('a non-owner cannot read the circuit, investor links or public preview through Admin', async (t) => {
  const f = await fixture(t);
  await f.open('/admin');
  await present(f.page.getByRole('heading', { name: 'Acesso restrito' }));
  assert.equal(await f.page.getByRole('navigation').count(), 0);
  assert.deepEqual(f.requests.filter(({ pathname }) => pathname.startsWith('/admin/api/') || pathname.endsWith('.json'))
    .map(({ pathname }) => pathname), ['/admin/api/session']);
});
