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

async function createFixture(t, { reducedMotion = 'reduce', colorScheme = 'light', complete = false } = {}) {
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
  const peer = { name: 'peer-node', connected: true };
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
      if (url === '/api/local/provider') {
        const { kind } = body;
        const label = kind === 'deepseek-key' ? 'DeepSeek' : 'Codex (ACP)';
        Object.assign(bootstrap.provider, { configured: true, kind, label });
        return writeJson(response, 200, { ok: true, configured: true, kind, label });
      }
      if (url === '/api/local/cluster/join') {
        if (body.link !== 'pairing-link') {
          expectedFailures.push({ url, status: 400 });
          return writeJson(response, 400, { error: 'The pairing link is invalid.' });
        }
        bootstrap.cluster = { linked: true, peerCount: 1, peers: [peer] };
        return writeJson(response, 200, { ok: true, peerName: peer.name, peerCount: 1, peers: [peer] });
      }
      if (url === '/api/local/cluster/pair') {
        return writeJson(response, 200, { ok: true, link: 'pairing-link', expiresInMinutes: body.minutes ?? 15 });
      }
      if (url === '/api/local/doctor/chat') {
        return writeJson(response, 200, {
          reply: 'This node is ready.',
          provider: bootstrap.provider.label,
          cards: [
            card('InstallProgressCard', { title: 'Node setup', progress: 100 }),
            card('OpenProductCard', { product: 'Canvas', label: 'Open Canvas', url: '/canvas' }),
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
  page = await browser.newPage({ reducedMotion, colorScheme });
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
    if (new URL(request.url()).origin !== origin) failures.push([request.url(), 'cross-origin']);
  });
  page.on('requestfailed', (request) => failures.push([request.url(), request.failure()?.errorText]));

  return {
    page, origin, bootstrap, peer, requests, loaded, expectedFailures,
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
  await waitVisible(heading(page, 'Welcome to Arca'));
  assert.equal(await heading(page, 'Welcome to Arca').evaluate((node) => node === document.activeElement), true);
  assert.equal(await page.locator('#node-pill').textContent(), fixture.bootstrap.nodeName);
  assert.equal(await page.locator('#stage').evaluate((stage) => stage.inert), false);
  const landing = page.locator('.ark-splash-home');
  await waitVisible(landing);
  await button(page, 'Continue').click();
  assert.equal(await landing.count(), 0);
  await waitVisible(heading(page, 'Choose your AI provider'));
  fixture.assertClean();
});

test('lets users skip the splash with a pointer or the keyboard', { timeout: 15000 }, async (t) => {
  for (const input of ['pointer', 'keyboard']) {
    const fixture = await createFixture(t, { reducedMotion: 'no-preference' });
    const { page } = fixture;
    await fixture.open();
    await waitVisible(button(page, 'Skip intro'));
    if (input === 'pointer') await button(page, 'Skip intro').click();
    else await page.keyboard.press('Escape');
    await waitVisible(heading(page, 'Welcome to Arca'));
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
  await waitVisible(heading(page, 'Welcome to Arca'));
  assert.equal(await page.evaluate(() => window.splashShown), false);
  const html = page.locator('html');
  assert.equal(await html.getAttribute('data-theme'), 'dark');
  await page.emulateMedia({ colorScheme: 'light' });
  await page.waitForFunction(() => document.documentElement.dataset.theme === 'light');
  await button(page, 'Dark mode').click();
  assert.equal(await html.getAttribute('data-theme'), 'dark');
  await button(page, 'Dark mode').click();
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
    '/shared/logos/triskle-three-colours.svg',
  ]) {
    assert.ok(loaded.has(path), path);
  }

  assert.match(await page.locator('#identity-description').textContent(), /single Automagik ID/);
  assert.equal(await page.locator('#identity-step form').count(), 0);
  assert.equal(await page.getByRole('link', { name: /Automagik ID/ }).count(), 0);
  assert.equal(await page.locator('input[type=email]').count(), 0);
  await button(page, 'Continue').click();
  await waitVisible(heading(page, 'Choose your AI provider'));
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.waitForLoadState('networkidle');
  await page.reload();
  await waitVisible(heading(page, 'Welcome to Arca'));
  assert.equal(await html.getAttribute('data-theme'), 'light');
  fixture.assertClean();
});

test('uses the ready identity hook and updates recognition from bootstrap', { timeout: 15000 }, async (t) => {
  const fixture = await createFixture(t);
  const { page, bootstrap, origin } = fixture;
  const identity = new URL('/identity', origin);
  identity.protocol = 'https:';
  Object.assign(bootstrap.idStatus, { mode: 'ready', providerUrl: identity.href });
  await fixture.open();
  const link = page.getByRole('link', { name: /Connect or create your Automagik ID/ });
  await waitVisible(link);
  assert.equal(await link.getAttribute('href'), identity.href);
  assert.equal(await page.locator('#identity-step form').count(), 0);
  bootstrap.idStatus.connected = true;
  bootstrap.idStatus.userName = 'Account display name';
  await waitVisible(page.getByText(/Signed in with Automagik ID as Account display name/));
  await waitHidden(link);
  await button(page, 'Continue').click();
  await waitVisible(heading(page, 'Choose your AI provider'));
  fixture.assertClean();
});

test('configures detected ACP, pairs a cluster, flies into Doctor, and renders safe chat cards', { timeout: 24000 }, async (t) => {
  const fixture = await createFixture(t, { reducedMotion: 'no-preference' });
  const { page, peer, requests, expectedFailures } = fixture;
  await page.addInitScript(() => {
    window.flightScenes = [];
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
  await waitVisible(button(page, 'Skip intro'));
  await button(page, 'Skip intro').click();
  await button(page, 'Continue').click();
  const claude = button(page, /Claude Code \(ACP\)/);
  const codex = button(page, /Codex \(ACP\)/);
  assert.equal(await claude.getByText('Detected').isVisible(), false);
  assert.equal(await codex.getByText('Detected').isVisible(), true);
  await codex.click();
  await waitVisible(heading(page, 'Connect your cluster'));
  assert.deepEqual(requests[0], {
    url: '/api/local/provider', contentType: 'application/json', body: { kind: 'codex-acp' },
  });

  const pairing = page.getByRole('textbox', { name: 'Pairing link' });
  await pairing.fill('invalid-link');
  await button(page, /^Join cluster$/).click();
  await waitVisible(page.getByRole('alert').getByText('The pairing link is invalid.'));
  assert.deepEqual(expectedFailures, [{ url: '/api/local/cluster/join', status: 400 }]);
  await pairing.fill('pairing-link');
  await button(page, /^Join cluster$/).click();
  await waitVisible(page.locator('#cluster-step').getByText('peer-node · Connected'));
  assert.deepEqual(requests.slice(1, 3).map(({ url, body }) => [url, body]), [
    ['/api/local/cluster/join', { link: 'invalid-link' }],
    ['/api/local/cluster/join', { link: 'pairing-link' }],
  ]);
  await button(page, 'Open Doctor').click();
  await waitVisible(heading(page, 'Opening your local Doctor'));
  await waitVisible(heading(page, 'Local Doctor'));
  assert.deepEqual(await page.evaluate(() => window.flightScenes), ['loop', 'leave']);
  await waitVisible(page.locator('#chat').getByText('peer-node · Connected'));
  peer.connected = false;
  await waitVisible(page.locator('#chat').getByText('peer-node · Disconnected'));
  assert.equal(await button(page, 'Join a cluster').count(), 0);

  await button(page, 'Check this node').click();
  await waitVisible(page.getByText('This node is ready.', { exact: true }));
  await waitVisible(heading(page, 'Node setup'));
  assert.equal(await page.getByRole('progressbar', { name: 'Install progress' }).getAttribute('value'), '100');
  assert.equal(await page.locator('.arca-card-fallback').last().textContent(), markup);
  assert.equal(await page.locator('#conversation script, #conversation img, #conversation a').count(), 0);
  assert.equal(await page.getByRole('button', { name: /Canvas/ }).count(), 0);
  assert.equal(await page.getByRole('link', { name: /Canvas/ }).count(), 0);
  assert.equal(await page.title(), 'Arca · Local setup');
  assert.deepEqual(requests[3].body, { message: 'Check this node', history: [] });

  const message = page.getByRole('textbox', { name: 'Message the local Doctor' });
  await message.fill('What did you check?');
  await message.press('Enter');
  await waitVisible(page.getByText('This node is ready.', { exact: true }).nth(1));
  assert.deepEqual(requests[4].body, {
    message: 'What did you check?',
    history: [
      { role: 'user', content: 'Check this node' },
      { role: 'assistant', content: 'This node is ready.' },
    ],
  });
  await button(page, 'Voice input').click();
  await waitVisible(page.getByText('Voice input is coming soon.'));
  fixture.assertClean();
});

test('pastes a DeepSeek key, continues standalone with reduced motion, and pairs later in chat',
  { timeout: 15000 }, async (t) => {
    const fixture = await createFixture(t);
    const { page, requests } = fixture;
    await fixture.open();
    await button(page, 'Continue').click();
    await button(page, /DeepSeek/).click();
    const key = page.getByLabel('DeepSeek API key');
    const inputValue = 'example input';
    assert.equal(await key.getAttribute('type'), 'password');
    await key.fill(inputValue);
    await button(page, 'Use DeepSeek').click();
    await waitVisible(heading(page, 'Connect your cluster'));
    assert.deepEqual(requests[0].body, { kind: 'deepseek-key', apiKey: inputValue });
    assert.equal(await key.inputValue(), '');
    await button(page, 'Continue standalone').click();
    await waitVisible(heading(page, 'Local Doctor'));
    assert.equal(await heading(page, 'Opening your local Doctor').count(), 0);
    const join = button(page, 'Join a cluster');
    await waitVisible(join);
    await join.click();
    await page.getByLabel('Pairing link').fill('pairing-link');
    await button(page, /^Join cluster$/).click();
    await waitVisible(page.locator('#chat').getByText('peer-node · Connected'));
    await waitHidden(join);
    assert.deepEqual(requests[1].body, { link: 'pairing-link' });
    fixture.assertClean();
  });

test('opens Doctor directly for a completed node', { timeout: 10000 }, async (t) => {
  const fixture = await createFixture(t, { complete: true, reducedMotion: 'no-preference' });
  const { page } = fixture;
  await fixture.open();
  await waitVisible(heading(page, 'Local Doctor'));
  await waitHidden(page.locator('[data-ark-splash]'));
  await waitHidden(heading(page, 'Welcome to Arca'));
  assert.deepEqual(fixture.requests, []);
  fixture.assertClean();
});
