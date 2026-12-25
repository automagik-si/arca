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

const markup = '<img src="/unexpected" onerror="document.title=\'changed\'"><script>document.title="changed"</script>';
const card = (type, props) => ({ root: 'card', elements: { card: { type, props } } });

let browser;
before(async () => { browser = await chromium.launch(); });
after(async () => { await browser?.close(); });

function writeJson(response, status, data) {
  response.writeHead(status, { 'Content-Type': 'application/json' });
  response.end(JSON.stringify(data));
}

async function createFixture(t, { reducedMotion = 'reduce', colorScheme = 'light', complete = false, viewport } = {}) {
  const bootstrap = {
    nodeName: 'test-node',
    arcaVersion: '0.60.0',
    onboardingComplete: complete,
    hasProjects: false,
    incusReady: true,
    idStatus: { mode: 'deferred', connected: false, providerUrl: null, userName: null },
    provider: {
      configured: complete,
      kind: complete ? 'codex-acp' : null,
      label: complete ? 'Codex (ACP)' : null,
      detectedAcp: [
        { id: 'claude-acp', label: 'Claude Code (ACP)', available: false },
        { id: 'codex-acp', label: 'Codex (ACP)', available: true },
      ],
    },
    cluster: { linked: false, peerCount: 0, peers: [] },
  };
  const authorizeUrl = 'https://id.automagik.si/authorize';
  const signIn = { authorizeUrl };
  const requests = [];
  const expectedFailures = [];
  const failures = [];
  const consoleErrors = [];
  const pageErrors = [];
  const loaded = new Set();

  const server = createServer(async (request, response) => {
    const { url, method } = request;
    if (method === 'GET' && url === '/api/local/bootstrap') return writeJson(response, 200, bootstrap);
    if (method === 'POST' && url.startsWith('/api/local/')) {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const body = JSON.parse(Buffer.concat(chunks).toString());
      requests.push({ url, contentType: request.headers['content-type'], body });
      if (url === '/api/local/identity/start') return writeJson(response, 200, signIn);
      if (url === '/api/local/provider') {
        const { kind, apiKey } = body;
        if (kind === 'deepseek-key' && apiKey === 'recusada') {
          expectedFailures.push({ url, status: 401 });
          return writeJson(response, 401, { error: 'Chave da DeepSeek recusada. Verifique a chave e tente novamente.' });
        }
        const label = kind === 'deepseek-key' ? 'DeepSeek (chave API)' : 'Codex (ACP)';
        Object.assign(bootstrap.provider, { configured: true, kind, label });
        return writeJson(response, 200, { ok: true, configured: true, kind, label });
      }
      if (url === '/api/local/doctor/chat') {
        if (body.message === 'Falha do provedor') {
          expectedFailures.push({ url, status: 502 });
          return writeJson(response, 502, { error: 'Não foi possível falar com a DeepSeek agora.' });
        }
        return writeJson(response, 200, {
          reply: 'O nó está pronto.',
          provider: bootstrap.provider.label,
          cards: [
            card('ProjectStatsCard', { title: 'Visão do nó', stats: [{ label: 'Projetos', value: 1 }] }),
            card('OpenProductCard', { title: 'Abrir Canvas', product: 'Canvas', label: 'Abrir Canvas' }),
            card('UnknownCard', { summary: markup }),
          ],
          hasProjects: bootstrap.hasProjects,
        });
      }
    }
    const path = url === '/onboard' ? 'self-hosted/index.html'
      : url.startsWith('/onboard/') ? 'self-hosted/' + url.slice('/onboard/'.length)
        : url.startsWith('/shared/') ? url.slice(1) : '';
    if (method === 'GET' && path && !path.includes('..')) {
      try {
        const bytes = await readFile(new URL(path, dist));
        response.writeHead(200, { 'Content-Type': types[extname(path)] ?? 'application/octet-stream' });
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
  const origin = 'http://' + loopback + ':' + server.address().port;
  page = await browser.newPage({ reducedMotion, colorScheme, viewport });
  page.setDefaultTimeout(7000);
  page.setDefaultNavigationTimeout(8000);

  page.on('pageerror', (error) => pageErrors.push(error.message));
  page.on('console', (message) => {
    if (message.type() !== 'error') return;
    const url = message.location().url;
    if (url.startsWith(origin) && expectedFailures.some((failure) =>
      new URL(url).pathname === failure.url &&
      message.text().startsWith('Failed to load resource:') && message.text().includes(String(failure.status)),
    )) return;
    consoleErrors.push(message.text());
  });
  page.on('response', (response) => {
    const url = new URL(response.url());
    if (response.ok()) loaded.add(url.pathname);
    else if (!expectedFailures.some((item) => item.url === url.pathname && item.status === response.status())) {
      failures.push([url.pathname, response.status()]);
    }
  });
  page.on('request', (request) => {
    if (request.isNavigationRequest() && request.url() === authorizeUrl) return;
    if (new URL(request.url()).origin !== origin) failures.push([request.url(), 'cross-origin']);
  });
  page.on('requestfailed', (request) => failures.push([request.url(), request.failure()?.errorText]));

  return {
    page, origin, bootstrap, requests, loaded, expectedFailures, signIn,
    open: () => page.goto(origin + '/onboard'),
    assertClean() {
      assert.deepEqual(consoleErrors, []);
      assert.deepEqual(pageErrors, []);
      assert.deepEqual(failures, []);
    },
  };
}

const heading = (page, name) => page.getByRole('heading', { name, exact: true });
const button = (page, name) => page.getByRole('button', { name });
const waitVisible = (locator) => locator.waitFor({ state: 'visible', timeout: 8000 });
const waitHidden = (locator) => locator.waitFor({ state: 'hidden', timeout: 8000 });

test('plays the Page B splash and settles the logo into first-launch setup', { timeout: 20000 }, async (t) => {
  const fixture = await createFixture(t, { reducedMotion: 'no-preference' });
  const { page } = fixture;
  await fixture.open();
  const splash = page.locator('[data-ark-splash]');
  await waitVisible(splash);
  assert.equal(await splash.locator('canvas').evaluate((canvas) => canvas.width > 300), true);
  assert.equal(await page.locator('#stage').evaluate((stage) => stage.inert), true);
  await waitHidden(splash);
  await waitVisible(heading(page, 'Seu Arca está pronto pra começar'));
  assert.equal(await heading(page, 'Seu Arca está pronto pra começar').evaluate((node) => node === document.activeElement), true);
  assert.equal(await page.locator('#node-pill').textContent(), fixture.bootstrap.nodeName + ' · Arca ' + fixture.bootstrap.arcaVersion);
  assert.equal(await page.locator('#stage').evaluate((stage) => stage.inert), false);
  const landing = page.locator('.ark-splash-home');
  await waitVisible(landing);
  await button(page, 'Continuar neste nó').click();
  assert.equal(await landing.count(), 0);
  await waitVisible(heading(page, 'Qual IA o Doctor deve usar?'));
  fixture.assertClean();
});

test('lets users skip the splash with a pointer or the keyboard', { timeout: 15000 }, async (t) => {
  for (const input of ['pointer', 'keyboard']) {
    const fixture = await createFixture(t, { reducedMotion: 'no-preference' });
    const { page } = fixture;
    await fixture.open();
    await waitVisible(button(page, 'Pular introdução'));
    if (input === 'pointer') await button(page, 'Pular introdução').click();
    else await page.keyboard.press('Escape');
    await waitVisible(heading(page, 'Seu Arca está pronto pra começar'));
    await waitHidden(page.locator('[data-ark-splash]'));
    fixture.assertClean();
  }
});

test('uses a reduced-motion welcome, follows the system theme, and loads all assets locally', { timeout: 15000 }, async (t) => {
  const fixture = await createFixture(t, { colorScheme: 'dark' });
  const { page, loaded } = fixture;
  await page.addInitScript(() => {
    window.splashShown = false;
    const observer = new MutationObserver(() => {
      if (document.documentElement.classList.contains('ark-splash-on')) window.splashShown = true;
    });
    observer.observe(document, { subtree: true, attributes: true, attributeFilter: ['class'] });
  });
  await fixture.open();
  await waitVisible(heading(page, 'Seu Arca está pronto pra começar'));
  assert.equal(await page.evaluate(() => window.splashShown), false);
  const html = page.locator('html');
  assert.equal(await html.getAttribute('data-theme'), 'dark');
  await page.emulateMedia({ colorScheme: 'light' });
  await page.waitForFunction(() => document.documentElement.dataset.theme === 'light');
  await button(page, 'Tema escuro').click();
  assert.equal(await html.getAttribute('data-theme'), 'dark');
  await button(page, 'Tema escuro').click();
  assert.equal(await html.getAttribute('data-theme'), 'light');

  const assets = await page.evaluate(async () => {
    await document.fonts.ready;
    const fonts = [...document.fonts].map((font) => [font.family.replaceAll('"', ''), font.status]);
    const icons = [...document.querySelectorAll('link[rel~="icon"], link[rel="apple-touch-icon"]')];
    const dimensions = await Promise.all(icons.map(async (icon) => {
      const image = new Image();
      image.src = icon.href;
      await image.decode();
      return [image.naturalWidth, image.naturalHeight];
    }));
    return { fonts, dimensions };
  });
  assert.deepEqual(assets.fonts, [['Fredoka', 'loaded'], ['DM Sans', 'loaded']]);
  const [faviconPng, faviconSvg, touchIcon] = assets.dimensions;
  assert.deepEqual(faviconPng, [32, 32]);
  assert.ok(faviconSvg[0] > 0 && faviconSvg[0] === faviconSvg[1]);
  assert.deepEqual(touchIcon, [180, 180]);
  for (const path of [
    '/onboard', '/onboard/app.js', '/onboard/app.css', '/shared/tokens.css', '/shared/arca-ds.css',
    '/shared/arca-ark/arca-ark-flight.js', '/shared/arca-ark/arca-ark-splash.js',
    '/shared/arca-ark/arca-ark-horizontal.svg', '/shared/arca-ark/favicon.svg',
    '/shared/arca-ark/favicon-32.png', '/shared/arca-ark/apple-touch-icon-180.png',
    '/shared/fonts/fredoka-latin.woff2', '/shared/fonts/dm-sans-latin.woff2',
  ]) {
    assert.ok(loaded.has(path), path);
  }

  assert.match(await page.locator('#identity-description').textContent(), /Seu Automagik ID/);
  assert.equal(await page.locator('#identity-step form').count(), 0);
  assert.equal(await page.getByRole('link', { name: /Automagik ID/ }).count(), 0);
  assert.equal(await page.locator('input[type=email]').count(), 0);
  await button(page, 'Continuar neste nó').click();
  await waitVisible(heading(page, 'Qual IA o Doctor deve usar?'));
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.waitForLoadState('networkidle');
  await page.reload();
  await waitVisible(heading(page, 'Seu Arca está pronto pra começar'));
  assert.equal(await html.getAttribute('data-theme'), 'light');
  fixture.assertClean();
});

test('uses the ready identity hook and updates recognition from bootstrap', { timeout: 15000 }, async (t) => {
  const fixture = await createFixture(t);
  const { page, bootstrap } = fixture;
  Object.assign(bootstrap.idStatus, { mode: 'ready', providerUrl: 'https://id.automagik.si' });
  await fixture.open();
  const link = page.getByRole('link', { name: /Conectar ou criar seu Automagik ID/ });
  await waitVisible(link);
  await link.locator('img').evaluate((img) => img.decode());
  assert.ok(fixture.loaded.has('/shared/logos/triskle-three-colours.svg'));
  assert.equal(await link.getAttribute('href'), 'https://id.automagik.si/');
  assert.equal(await page.locator('#identity-step form').count(), 0);
  const refresh = button(page, 'Atualizar status do ID');
  await refresh.click();
  await waitVisible(page.getByText('Aguardando a confirmação do Automagik ID.'));
  Object.assign(bootstrap.idStatus, { connected: true, userName: '  Ana Maria Silva  ' });
  await refresh.click();
  await waitVisible(heading(page, 'Bem-vindo de volta, Ana'));
  await waitHidden(link);
  assert.equal(await page.locator('#identity-link').getAttribute('href'), null);
  assert.equal(await page.locator('#owner-initials').textContent(), 'AS');
  await waitHidden(refresh);
  await waitHidden(button(page, 'Continuar neste nó'));
  await button(page, 'Continuar como Ana Maria Silva').click();
  await waitVisible(heading(page, 'Qual IA o Doctor deve usar?'));
  assert.deepEqual(fixture.requests, []);
  fixture.assertClean();
});

test('recognizes a cached account only for connected status and forgets the name on disconnect', async (t) => {
  const fixture = await createFixture(t, { viewport: { width: 320, height: 690 }, colorScheme: 'dark' });
  const { page, bootstrap } = fixture;
  Object.assign(bootstrap.idStatus, { mode: 'ready', connected: true, userName: 'João', offline: true });
  await fixture.open();
  await waitVisible(heading(page, 'Bem-vindo de volta, João'));
  await waitVisible(page.getByText(/Sem internet/));
  assert.equal(await page.locator('#owner-initials').textContent(), 'J');
  bootstrap.idStatus.userName = 'Á'.repeat(100);
  await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  await waitVisible(heading(page, 'Bem-vindo de volta, ' + bootstrap.idStatus.userName));
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  bootstrap.idStatus.userName = null;
  await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  await waitVisible(button(page, 'Continuar com meu ID'));
  Object.assign(bootstrap.idStatus, { mode: 'deferred', userName: 'João' });
  await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  await waitVisible(button(page, 'Continuar neste nó'));
  assert.doesNotMatch(await page.locator('#identity-step').textContent(), /João|Sem internet/);
  assert.deepEqual(fixture.requests, []);
  fixture.assertClean();
});

test('drops a stale name when the node stops reporting identity and recovers on refresh', async (t) => {
  const fixture = await createFixture(t);
  const { page, bootstrap } = fixture;
  Object.assign(bootstrap.idStatus, { mode: 'ready', connected: true, userName: 'Ana Silva' });
  await fixture.open();
  await waitVisible(button(page, 'Continuar como Ana Silva'));
  await page.route('**/api/local/bootstrap', route => route.fulfill({ json: {} }));
  await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  await waitVisible(page.getByText(/Não foi possível consultar o nó/));
  assert.doesNotMatch(await page.locator('#identity-step').textContent(), /Ana Silva/);
  await page.unroute('**/api/local/bootstrap');
  Object.assign(bootstrap.idStatus, { connected: false, providerUrl: 'https://id.automagik.si/' });
  await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  await waitVisible(button(page, 'Atualizar status do ID'));
  assert.equal(await page.locator('#identity-error').textContent(), '');
  fixture.assertClean();
});

test('keeps local setup available when the identity destination is unavailable', async (t) => {
  const fixture = await createFixture(t);
  const { page, bootstrap } = fixture;
  Object.assign(bootstrap.idStatus, { mode: 'ready', providerUrl: 'https://unrelated.invalid/', userName: 'Ana' });
  await fixture.open();
  await waitVisible(button(page, 'Continuar neste nó'));
  assert.equal(await page.locator('#identity-link').getAttribute('href'), null);
  assert.doesNotMatch(await page.locator('#identity-step').textContent(), /Ana/);
  await button(page, 'Continuar neste nó').click();
  await waitVisible(heading(page, 'Qual IA o Doctor deve usar?'));
  fixture.assertClean();
});

test('starts sign-in at the local node only on demand and returns to the recognized owner', async (t) => {
  const fixture = await createFixture(t);
  const { page, bootstrap, signIn, requests } = fixture;
  Object.assign(bootstrap.idStatus, { mode: 'ready', startPath: '/api/local/identity/start' });
  await page.route(signIn.authorizeUrl, route => route.fulfill({ body: '<title>Test ID</title>', contentType: 'text/html' }));
  await fixture.open();
  const start = button(page, 'Entrar com Automagik ID');
  await waitVisible(start);
  assert.deepEqual(requests, []);
  await start.click();
  await page.waitForURL(signIn.authorizeUrl);
  assert.deepEqual(requests, [{ url: '/api/local/identity/start', contentType: 'application/json', body: {} }]);
  Object.assign(bootstrap.idStatus, { connected: true, userName: 'Ana Silva' });
  await fixture.open();
  await waitVisible(button(page, 'Continuar como Ana Silva'));
  await waitHidden(start);
  assert.equal(requests.length, 1);
  fixture.assertClean();
});

test('keeps one login active across a late bootstrap failure and restores the form on Back', { timeout: 15000 }, async (t) => {
  const fixture = await createFixture(t);
  const { page, bootstrap, signIn, requests } = fixture;
  Object.assign(bootstrap.idStatus, { mode: 'ready', startPath: '/api/local/identity/start' });
  await fixture.open();
  const start = button(page, 'Entrar com Automagik ID');
  await waitVisible(start);
  const poll = Promise.withResolvers();
  const login = Promise.withResolvers();
  const go = Promise.withResolvers();
  await page.route('**/api/local/bootstrap', route => poll.resolve(route));
  await page.route('**/api/local/identity/start', async route => {
    login.resolve();
    await go.promise;
    await route.continue();
  });
  await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  const pending = await poll.promise;
  await start.click();
  await login.promise;
  await pending.fulfill({ json: {} });
  await page.unroute('**/api/local/bootstrap');
  await waitVisible(start);
  assert.ok(await start.isDisabled());
  // Check the outgoing document at pagehide. Playwright locators wait for the new page.
  await page.evaluate(() => window.addEventListener('pagehide', () => {
    sessionStorage.setItem('disabled-on-leave', String(document.querySelector('#identity-start').disabled));
  }, { once: true }));
  await page.route(signIn.authorizeUrl, route => route.fulfill({ body: '<title>Test ID</title>', contentType: 'text/html' }));
  go.resolve();
  await page.waitForURL(signIn.authorizeUrl);
  assert.equal(requests.length, 1);
  await page.goBack();
  assert.equal(await page.evaluate(() => sessionStorage.getItem('disabled-on-leave')), 'true');
  await waitVisible(start);
  // Chromium automation may reload the page instead of using its back-forward cache.
  await page.evaluate(() => {
    document.querySelector('#identity-start').disabled = true;
    document.querySelector('#identity-feedback').textContent = 'Abrindo o Automagik ID…';
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
  });
  assert.ok(await start.isEnabled());
  assert.equal(await page.locator('#identity-feedback').textContent(), '');
  assert.equal(requests.length, 1);
  fixture.assertClean();
});

test('an unavailable sign-in destination leaves local setup usable', async (t) => {
  const fixture = await createFixture(t);
  const { page, bootstrap, signIn } = fixture;
  Object.assign(bootstrap.idStatus, { mode: 'ready', startPath: '/api/local/identity/start' });
  signIn.authorizeUrl = 'https://unrelated.invalid/';
  await fixture.open();
  await button(page, 'Entrar com Automagik ID').click();
  await waitVisible(page.getByRole('alert').filter({ hasText: /Não foi possível abrir o Automagik ID/ }));
  await button(page, 'Continuar neste nó').click();
  await waitVisible(heading(page, 'Qual IA o Doctor deve usar?'));
  await button(page, 'Voltar').click();
  await waitVisible(button(page, 'Entrar com Automagik ID'));
  assert.equal(await page.locator('#identity-error').textContent(), '');
  fixture.assertClean();
});

test('selects an available provider, launches straight into Doctor, and renders answers and errors',
  { timeout: 24000 }, async (t) => {
    const fixture = await createFixture(t, { reducedMotion: 'no-preference' });
    const { page, requests, expectedFailures } = fixture;
    await page.addInitScript(() => {
      window.flightScenes = [];
      window.wizardTransitions = 0;
      const startTransition = document.startViewTransition.bind(document);
      document.startViewTransition = (update) => {
        window.wizardTransitions++;
        return startTransition(update);
      };
      let flight;
      Object.defineProperty(window, 'ArcaArkFlight', {
        configurable: true,
        get: () => flight,
        set(api) {
          const mount = api.mount;
          api.mount = (canvas, options) => {
            const player = mount(canvas, options);
            if (canvas.id !== 'launch-flight') return player;
            window.flightScenes.push(options.scene);
            const setScene = player.setScene;
            player.setScene = (name) => {
              window.flightScenes.push(name);
              setScene(name);
            };
            return player;
          };
          flight = api;
        },
      });
    });

    await fixture.open();
    await button(page, 'Pular introdução').click();
    await button(page, 'Continuar neste nó').click();
    const claude = button(page, /Claude Code \(ACP\)/);
    const codex = button(page, /Codex \(ACP\)/);
    assert.equal(await claude.isDisabled(), true);
    assert.equal(await claude.getByText('Não instalado nesta máquina').isVisible(), true);
    assert.equal(await codex.isEnabled(), true);
    assert.equal(await codex.getByText('✓ Encontrado').isVisible(), true);
    assert.equal(await page.locator('#cluster-step, #pairing-link').count(), 0);
    assert.equal(await button(page, /conta DeepSeek/).count(), 0);

    await button(page, /Colar chave API DeepSeek/).click();
    const key = page.getByLabel('Chave API DeepSeek', { exact: true });
    assert.equal(await key.getAttribute('type'), 'password');
    assert.equal(await key.getAttribute('placeholder'), 'sk-…');
    await key.fill('recusada');
    await button(page, 'Conectar e abrir').click();
    await waitVisible(page.locator('#provider-error'));
    assert.match(await page.locator('#provider-error').textContent(), /Verifique a chave/);
    assert.equal(await claude.isDisabled(), true);
    assert.equal(await heading(page, 'Doctor local').isVisible(), false);

    const inputValue = 'mock-input';
    await key.fill(inputValue);
    await button(page, 'Conectar e abrir').click();
    await waitVisible(page.getByRole('heading', { name: /Ligando seu Doctor/ }));
    await waitVisible(heading(page, 'Doctor local'));
    assert.equal(await key.inputValue(), '');
    assert.deepEqual(requests[1], {
      url: '/api/local/provider', contentType: 'application/json',
      body: { kind: 'deepseek-key', apiKey: inputValue },
    });
    assert.deepEqual(await page.evaluate(() => window.flightScenes), ['loop', 'leave']);
    assert.equal(await page.evaluate(() => window.wizardTransitions), 3);

    const message = page.getByRole('textbox', { name: 'Mensagem para o Doctor' });
    await message.fill('Como está o meu nó?');
    await message.press('Enter');
    await waitVisible(page.getByText('O nó está pronto.', { exact: true }));
    await waitVisible(heading(page, 'Visão do nó'));
    assert.equal(await page.locator('.doctor-byline').count(), 2);
    assert.equal(await page.locator('.arca-card-stats dd').textContent(), '1');
    assert.equal(await page.locator('.arca-card-fallback').textContent(), markup);
    assert.equal(await page.locator('#conversation script, #conversation img, #conversation a').count(), 0);
    assert.equal(await page.getByText('Abrir Canvas').count(), 0);
    assert.equal(await button(page, 'Ver projetos').count(), 0);
    assert.deepEqual(requests[2].body, { message: 'Como está o meu nó?', history: [] });

    await message.fill('Falha do provedor');
    await message.press('Enter');
    await waitVisible(page.locator('#chat-error'));
    assert.equal(await page.locator('#chat-error').textContent(), 'Não foi possível falar com a DeepSeek agora.');
    assert.equal(await message.inputValue(), 'Falha do provedor');
    assert.equal(await page.locator('.doctor-byline').count(), 2);
    assert.deepEqual(requests[3].body, {
      message: 'Falha do provedor',
      history: [
        { role: 'user', content: 'Como está o meu nó?' },
        { role: 'assistant', content: 'O nó está pronto.' },
      ],
    });
    assert.deepEqual(expectedFailures.map(({ status }) => status), [401, 502]);
    assert.equal(requests.some(({ url }) => url.includes('/cluster/')), false);
    fixture.assertClean();
  });

test('switches providers and preserves the conversation on a narrow screen', { timeout: 15000 }, async (t) => {
  const fixture = await createFixture(t, { complete: true, viewport: { width: 320, height: 640 } });
  const { page, requests } = fixture;
  await fixture.open();
  await waitVisible(heading(page, 'Doctor local'));
  const checkWidth = async () => assert.equal(await page.evaluate(
    () => document.documentElement.scrollWidth === window.innerWidth,
  ), true);
  await button(page, 'Tema escuro').click();
  assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');
  await checkWidth();
  await button(page, 'Como está este nó?').click();
  await waitVisible(heading(page, 'Visão do nó'));
  await button(page, /Trocar provedor de IA · Codex/).click();
  await waitVisible(heading(page, 'Qual IA o Doctor deve usar?'));
  await button(page, 'Voltar à conversa').click();
  await waitVisible(heading(page, 'Visão do nó'));
  await button(page, /Trocar provedor de IA · Codex/).click();
  await button(page, /Colar chave API DeepSeek/).click();
  await checkWidth();
  await page.getByLabel('Chave API DeepSeek').fill('mock-input');
  await button(page, 'Conectar e abrir').click();
  await waitVisible(button(page, /Trocar provedor de IA · DeepSeek/));
  await waitVisible(heading(page, 'Visão do nó'));
  assert.equal(await page.locator('#launch').isVisible(), false);
  assert.equal(requests[1].body.kind, 'deepseek-key');
  await button(page, 'Tema escuro').click();
  assert.equal(await page.locator('html').getAttribute('data-theme'), 'light');
  await checkWidth();
  fixture.assertClean();
});

test('lets a node with projects configure its first provider with reduced motion', { timeout: 12000 }, async (t) => {
  const fixture = await createFixture(t);
  const { page, bootstrap, requests } = fixture;
  bootstrap.onboardingComplete = bootstrap.hasProjects = true;
  for (const provider of bootstrap.provider.detectedAcp) provider.available = false;
  await fixture.open();
  await button(page, 'Continuar neste nó').click();
  for (const provider of [/Claude Code \(ACP\)/, /Codex \(ACP\)/]) {
    assert.equal(await button(page, provider).isDisabled(), true);
    assert.equal(await button(page, provider).getByText('Não instalado nesta máquina').isVisible(), true);
  }
  await button(page, /Colar chave API DeepSeek/).click();
  await page.getByLabel('Chave API DeepSeek').fill('mock-input');
  await button(page, 'Conectar e abrir').click();
  await waitVisible(heading(page, 'Doctor local'));
  assert.equal(await page.locator('#launch').isVisible(), false);
  await waitVisible(button(page, 'Ver projetos'));
  assert.equal(requests.length, 1);
  fixture.assertClean();
});

test('opens Doctor directly for a node with a configured provider', { timeout: 10000 }, async (t) => {
  const fixture = await createFixture(t, { complete: true, reducedMotion: 'no-preference' });
  const { page } = fixture;
  await fixture.open();
  await waitVisible(heading(page, 'Doctor local'));
  await waitHidden(page.locator('[data-ark-splash]'));
  await waitHidden(heading(page, 'Seu Arca está pronto pra começar'));
  assert.deepEqual(fixture.requests, []);
  fixture.assertClean();
});
