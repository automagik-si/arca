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
const mime = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript',
  '.png': 'image/png', '.svg': 'image/svg+xml', '.woff2': 'font/woff2',
};
const json = (route, body, status = 200) => route.fulfill({
  status, json: body, headers: { 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' },
});
const denied = { error: { code: 'Forbidden', message: 'Acesso negado.' } };
const present = (locator) => locator.waitFor({ state: 'visible', timeout: 5000 });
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
  const state = {
    public: structuredClone(publicSnapshot),
    investor: { data: { public: structuredClone(publicSnapshot), finance } },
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
      const file = pathname === '/open' || irDocument ? 'open/index.html'
        : /^\/open\/app\.(?:css|js)$|^\/shared\/[\w./-]+$/.test(pathname) && !pathname.includes('..')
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
