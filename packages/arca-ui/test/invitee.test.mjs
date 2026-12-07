import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname } from 'node:path';
import { after, before, test } from 'node:test';
import { setTimeout as pause } from 'node:timers/promises';
import { chromium } from 'playwright';

const dist = new URL('../dist/', import.meta.url);
const example = 'https://workspace-1.example.com/';
const idURL = 'https://id.automagik.si/sign-in';
const markup = '<script>window.executed = true</script><img src=x onerror="window.executed = true">';
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";
const types = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2',
};

let browser;
before(async () => {
  browser = await chromium.launch({ args: ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream'] });
});
after(async () => { await browser?.close(); });

function card(type, props) {
  return { root: 'card', elements: { card: { type, props } } };
}

function frame(event, data, eol = '\n') {
  return 'event: ' + event + eol + 'data: ' + JSON.stringify(data) + eol + eol;
}

function progress(stage, percent) {
  return { stage, card: card('InstallProgressCard', { progress: percent, status: 'Passo ' + stage + ' de 4' }) };
}

function ready(url = example) {
  return { url, card: card('OpenProductCard', { product: 'Automagik' }) };
}

function json(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

function sse(res) {
  res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
  res.flushHeaders();
}

async function fixture(t, options = {}) {
  const {
    viewport = { width: 1440, height: 900 }, colorScheme = 'light', reducedMotion = 'reduce',
    inviteeName = 'Ana', signInUrl = idURL, deployStream, doctorStream, deployment, deployStart,
  } = options;
  let authenticated = options.authenticated ?? true;
  let turn = 0;
  let deploys = 0;
  const notifications = new Set();
  const calls = [];
  const expectedHttpErrors = new Map();
  const faults = [];
  const loaded = new Set();
  let origin;

  async function handle(req, res) {
    const url = new URL(req.url, origin);
    const { pathname } = url;
    res.setHeader('Content-Security-Policy', csp);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'microphone=(self)');
    if (pathname.startsWith('/v1/')) {
      const chunks = [];
      for await (const value of req) chunks.push(value);
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks)) : undefined;
      calls.push({ route: pathname + url.search, method: req.method, body, key: req.headers['idempotency-key'] });
      if (pathname.startsWith('/v1/invites/')) {
        const status = { expired: 410, invalid: 404, used: 409 }[pathname.split('/').at(-1)];
        if (status) {
          expectedHttpErrors.set(pathname, status);
          return json(res, status, { error: 'invite_unavailable' });
        }
        return json(res, 200, {
          status: 'valid', inviterName: 'Ana', inviteeName, creditSummary: '10 créditos para começar',
        });
      }
      if (pathname === '/v1/welcome') {
        return json(res, 200, { authenticated, signInUrl, deployment, notified: [...notifications] });
      }
      if (pathname === '/v1/welcome/whatsapp/start') {
        return json(res, 200, { challengeId: 'challenge-1' });
      }
      if (pathname === '/v1/welcome/whatsapp/verify') {
        if (body.code !== '123456') {
          expectedHttpErrors.set(pathname, 422);
          return json(res, 422, { error: 'wrong_otp' });
        }
        authenticated = true;
        return json(res, 200, { verified: true });
      }
      if (pathname === '/v1/doctor/message') {
        // Like the Doctor, keep the caller's turnId and mint one only when it is omitted.
        return json(res, 202, { turnId: body?.turnId ?? 'turn-' + ++turn });
      }
      if (pathname === '/v1/doctor/stream') {
        sse(res);
        if (doctorStream?.(res, url)) return;
        const response = frame('text', { text: 'Olá! ' }, '\r\n') +
          frame('text', { text: 'Posso te ajudar a escolher.' }) +
          frame('card', card('FamilyMenuCard', { items: ['Automagik', 'Omni', 'Mykes', 'Lembr'] })) +
          frame('done', {});
        const bytes = Buffer.from(response);
        // Split both a multibyte character and a CRLF across transport writes.
        const accent = bytes.indexOf(Buffer.from('á')) + 1;
        const carriageReturn = bytes.indexOf(13) + 1;
        res.write(bytes.subarray(0, carriageReturn));
        await pause(12);
        if (res.destroyed) return;
        res.write(bytes.subarray(carriageReturn, accent));
        await pause(12);
        if (!res.destroyed) res.end(bytes.subarray(accent));
        return;
      }
      const notify = /^\/v1\/family\/(omni|mykes|lembr)\/notify$/.exec(pathname);
      if (notify) {
        notifications.add(notify[1]);
        return json(res, 200, { subscribed: true });
      }
      if (pathname === '/v1/templates') {
        return json(res, 200, { templates: [{ id: 'automagik', product: 'automagik' }] });
      }
      if (pathname === '/v1/projects') {
        return json(res, 201, { id: 'workspace-1' });
      }
      if (pathname === '/v1/projects/workspace-1/deploys') {
        deploys++;
        if (deployStart) return deployStart(res, deploys);
        return json(res, 202, { id: 'deploy-' + deploys });
      }
      const match = /^\/v1\/projects\/workspace-1\/deploys\/(deploy-\d+)\/stream$/.exec(pathname);
      if (match) {
        sse(res);
        if (deployStream) return deployStream(res, match[1]);
        return res.end(frame('progress', progress(4, 100)) + frame('ready', ready()));
      }
    }

    const asset = pathname === '/invitee/' ? 'invitee/index.html'
      : /^\/(invitee|shared)\/[\w./-]+$/.test(pathname) && !pathname.includes('..') ? pathname.slice(1) : '';
    if (asset) {
      try {
        const bytes = await readFile(new URL(asset, dist));
        res.writeHead(200, { 'Content-Type': types[extname(asset)] });
        return res.end(bytes);
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
    }
    res.writeHead(404).end();
  }

  const server = createServer((req, res) => void handle(req, res).catch((error) => {
    faults.push(error.message);
    res.destroy();
  }));
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, 'localhost', resolve);
  });
  origin = 'http://localhost:' + server.address().port;
  const context = await browser.newContext({ viewport, reducedMotion, colorScheme });
  t.after(async () => {
    await context.close();
    await new Promise((resolve) => {
      server.close(resolve);
      server.closeAllConnections();
    });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(6000);
  const external = [];
  const allowed = new Map();
  const requestFailures = [];
  await context.route('**/*', async (route) => {
    const url = route.request().url();
    if (new URL(url).origin === origin) return route.continue();
    external.push(url);
    const response = allowed.get(url);
    if (response) return route.fulfill(response);
    return route.abort();
  });
  context.on('requestfailed', (request) => {
    const url = new URL(request.url());
    const error = request.failure()?.errorText;
    // A terminal frame or page exit can cancel a still-open stream by design.
    if (url.origin === origin && /\/stream$/.test(url.pathname) && error === 'net::ERR_ABORTED') return;
    requestFailures.push([request.url(), error]);
  });
  page.on('pageerror', (error) => faults.push(error.message));
  page.on('console', (message) => {
    if (message.type() !== 'error') return;
    const location = message.location().url;
    const status = location.startsWith(origin) && expectedHttpErrors.get(new URL(location).pathname);
    if (!status || !message.text().startsWith('Failed to load resource:') || !message.text().includes(String(status))) {
      faults.push(message.text());
    }
  });
  page.on('response', (response) => {
    const url = new URL(response.url());
    if (response.ok()) loaded.add(url.pathname);
    else if (url.origin === origin && expectedHttpErrors.get(url.pathname) !== response.status()) {
      faults.push(url.pathname + ' ' + response.status());
    }
  });

  return {
    page, context, calls, origin, loaded, allowed,
    authorize() { authenticated = true; },
    open(code = 'valid') { return page.goto(origin + '/invitee/?code=' + code); },
    clean(expectedExternal = []) {
      assert.deepEqual(faults, []);
      assert.deepEqual(requestFailures, []);
      assert.deepEqual(external, expectedExternal);
    },
  };
}

const button = (page, name) => page.getByRole('button', { name, exact: true });
const heading = (page, name) => page.getByRole('heading', { name, exact: true });
const visible = (locator) => locator.waitFor({ state: 'visible' });
const TURN = /^turn-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function doctorTurns(f) {
  const messages = f.calls.filter(({ route }) => route === '/v1/doctor/message').map(({ body }) => body);
  const streams = f.calls.filter(({ route }) => route.startsWith('/v1/doctor/stream')).map(({ route }) => route);
  for (const { turnId } of messages) assert.match(turnId, TURN);
  return { messages, streams, ids: messages.map(({ turnId }) => turnId) };
}

const streamRoute = (turnId) => '/v1/doctor/stream?turn=' + turnId + '&inviteCode=valid';

async function openChat(f) {
  await f.open();
  await button(f.page, 'Começar').click();
  await visible(heading(f.page, 'Família Automagik'));
}

async function noOverflow(page) {
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true);
  assert.equal(await page.locator('#thread').evaluate((thread) => thread.scrollWidth <= thread.clientWidth), true);
}

test('opens a valid invite with its credit summary and one primary invitation action', async (t) => {
  const f = await fixture(t);
  const { page } = f;
  const response = await f.open();
  assert.match(response.headers()['content-security-policy'], /frame-ancestors 'none'/);
  assert.equal(response.headers()['cache-control'], 'no-store');
  assert.equal(response.headers()['x-content-type-options'], 'nosniff');
  await visible(heading(page, 'Oi, Ana! Boas-vindas ao Arca.'));
  await visible(page.getByText('Convite de Ana'));
  await visible(page.getByText('10 créditos para começar'));
  assert.equal(await page.getByRole('navigation').count(), 0);
  assert.equal(await page.locator('#arrival .arca-button-primary').count(), 1);
  await visible(button(page, 'Começar'));
  assert.deepEqual(f.calls.map(({ route }) => route), ['/v1/invites/valid']);
  f.clean();
});

for (const [code, title] of [['expired', 'Este convite expirou'], ['invalid', 'Convite inválido'], ['used', 'Convite já usado']]) {
  test('shows the ' + code + ' invitation state without offering sign-in', async (t) => {
    const f = await fixture(t);
    await f.open(code);
    await visible(heading(f.page, title));
    assert.equal(await button(f.page, 'Começar').count(), 0);
    assert.deepEqual(f.calls.map(({ route }) => route), ['/v1/invites/' + code]);
    f.clean();
  });
}

test('hands the passkey to Automagik ID and recognizes the session on return', async (t) => {
  const f = await fixture(t, { authenticated: false });
  await f.open();
  await button(f.page, 'Começar').click();
  const link = f.page.getByRole('link', { name: 'Entrar com digital ou Face ID ↗' });
  await visible(link);
  assert.equal(await link.getAttribute('href'), idURL);
  assert.equal(await f.page.locator('input[type=password]').count(), 0);
  f.clean();
  f.authorize();
  f.allowed.set(idURL, { status: 302, headers: { location: f.origin + '/invitee/?code=valid&identity=return' } });
  await link.click();
  await visible(heading(f.page, 'Família Automagik'));
  assert.equal(f.calls.filter(({ route }) => route === '/v1/welcome?code=valid').length, 2);
  f.clean([idURL]);
});

test('rejects hostile ID destinations and verifies the same account through WhatsApp', async (t) => {
  for (const signInUrl of ['javascript:alert(1)', 'http://id.automagik.si/', 'https://id.automagik.si.example.com/',
    'https://id.automagik.si@example.com/', 'https://id.automagik.si:8443/']) {
    const f = await fixture(t, { authenticated: false, signInUrl });
    await f.open();
    await button(f.page, 'Começar').click();
    await visible(f.page.getByText('A entrada por digital está indisponível. Você pode usar o WhatsApp.'));
    assert.equal(await f.page.locator('#passkey').getAttribute('href'), null);
    if (signInUrl.endsWith(':8443/')) {
      await button(f.page, 'Usar WhatsApp').click();
      await f.page.getByLabel('Número com código do país e DDD').fill('+1 (202) 555-0100');
      await button(f.page, 'Enviar código').click();
      const otp = f.page.getByLabel('Código recebido pelo WhatsApp');
      await otp.fill('111111');
      await button(f.page, 'Confirmar código').click();
      await visible(f.page.getByText('Código incorreto. Confira os dígitos e tente novamente.'));
      await otp.fill('123456');
      await button(f.page, 'Confirmar código').click();
      await visible(heading(f.page, 'Família Automagik'));
      assert.deepEqual(f.calls.filter(({ route }) => route.includes('/whatsapp/')).map(({ body }) => body), [
        { inviteCode: 'valid', phone: '+12025550100' },
        { inviteCode: 'valid', challengeId: 'challenge-1', code: '111111' },
        { inviteCode: 'valid', challengeId: 'challenge-1', code: '123456' },
      ]);
      assert.equal(f.calls.filter(({ route }) => route === '/v1/welcome?code=valid').length, 2);
    }
    f.clean();
  }
});

test('streams Doctor replies and subscribes to an upcoming product with one click', async (t) => {
  const f = await fixture(t);
  const { page } = f;
  await openChat(f);
  await visible(page.getByText('Olá! Posso te ajudar a escolher.', { exact: true }));
  await visible(button(page, 'Instalar Automagik'));
  const family = page.locator('[data-card-type="FamilyMenuCard"]');
  assert.equal(await family.getByText('Em breve', { exact: true }).count(), 3);
  await button(page, 'Quero ser avisado sobre Omni').click();
  await visible(button(page, 'Aviso ativado para Omni'));
  assert.equal(await button(page, 'Aviso ativado para Omni').isDisabled(), true);
  await page.getByRole('textbox', { name: 'Mensagem para o Doctor' }).fill('O que posso instalar?');
  await page.getByRole('textbox', { name: 'Mensagem para o Doctor' }).press('Enter');
  await visible(page.getByText('Olá! Posso te ajudar a escolher.', { exact: true }).nth(1));
  const { ids, streams } = doctorTurns(f);
  assert.equal(ids.length, 2);
  assert.notEqual(ids[0], ids[1]);
  assert.deepEqual(f.calls.filter(({ method }) => method === 'POST').map(({ route, body }) => [route, body]), [
    ['/v1/doctor/message', { inviteCode: 'valid', turnId: ids[0] }],
    ['/v1/family/omni/notify', { inviteCode: 'valid' }],
    ['/v1/doctor/message', { inviteCode: 'valid', turnId: ids[1], message: 'O que posso instalar?' }],
  ]);
  assert.deepEqual(streams, ids.map(streamRoute));
  f.clean();
});

test('retrying the first Doctor turn resends the same turnId and streams with the invite code', async (t) => {
  let streams = 0;
  const f = await fixture(t, {
    doctorStream(res) {
      if (++streams > 1) return false;
      // The first attempt draws a greeting and a card, then drops before done.
      res.end(frame('text', { text: 'Olá! ' }) +
        frame('card', card('FamilyMenuCard', { items: ['Automagik', 'Omni', 'Mykes', 'Lembr'] })));
      return true;
    },
  });
  const bubbles = f.page.locator('.bubble-doctor');
  const families = f.page.locator('[data-card-type="FamilyMenuCard"]');
  await f.open();
  await button(f.page, 'Começar').click();
  await visible(f.page.getByText('A resposta do Doctor foi interrompida. Tente novamente.'));
  assert.deepEqual(await bubbles.allTextContents(), ['Olá! ']);
  assert.equal(await families.count(), 1);
  await button(f.page, 'Tentar novamente').click();
  await visible(f.page.getByText('Olá! Posso te ajudar a escolher.', { exact: true }));
  await visible(heading(f.page, 'Família Automagik'));
  assert.equal(await button(f.page, 'Tentar novamente').isHidden(), true);
  // The replay starts at cursor 0, so it replaces the partial turn instead of adding to it.
  assert.deepEqual(await bubbles.allTextContents(), ['Olá! Posso te ajudar a escolher.']);
  assert.equal(await families.count(), 1);
  await visible(button(f.page, 'Instalar Automagik'));
  await f.page.getByRole('textbox', { name: 'Mensagem para o Doctor' }).fill('Quero ajuda.');
  await f.page.getByRole('textbox', { name: 'Mensagem para o Doctor' }).press('Enter');
  await visible(f.page.getByText('Olá! Posso te ajudar a escolher.', { exact: true }).nth(1));
  const { messages, ids } = doctorTurns(f);
  assert.deepEqual(messages, [
    { inviteCode: 'valid', turnId: ids[0] },
    { inviteCode: 'valid', turnId: ids[0] },
    { inviteCode: 'valid', turnId: ids[2], message: 'Quero ajuda.' },
  ]);
  assert.notEqual(ids[2], ids[0]);
  assert.deepEqual(doctorTurns(f).streams, [ids[0], ids[0], ids[2]].map(streamRoute));
  f.clean();
});

test('mints a hex turnId when the view lacks randomUUID but has getRandomValues', async (t) => {
  const f = await fixture(t);
  await f.page.addInitScript(() => {
    delete Crypto.prototype.randomUUID;
  });
  await openChat(f);
  assert.equal(await f.page.evaluate(() => typeof crypto.randomUUID), 'undefined');
  await f.page.getByRole('textbox', { name: 'Mensagem para o Doctor' }).fill('Quero ajuda.');
  await f.page.getByRole('textbox', { name: 'Mensagem para o Doctor' }).press('Enter');
  await visible(f.page.getByText('Olá! Posso te ajudar a escolher.', { exact: true }).nth(1));
  const messages = f.calls.filter(({ route }) => route === '/v1/doctor/message').map(({ body }) => body);
  const ids = messages.map(({ turnId }) => turnId);
  for (const id of ids) assert.match(id, /^turn-[0-9a-f]{32}$/);
  assert.notEqual(ids[0], ids[1]);
  assert.deepEqual(messages, [
    { inviteCode: 'valid', turnId: ids[0] },
    { inviteCode: 'valid', turnId: ids[1], message: 'Quero ajuda.' },
  ]);
  assert.deepEqual(f.calls.filter(({ route }) => route.startsWith('/v1/doctor/stream')).map(({ route }) => route),
    ids.map(streamRoute));
  f.clean();
});

test('records with the local microphone and sends audio through the same-origin composer', async (t) => {
  const f = await fixture(t);
  await f.context.grantPermissions(['microphone'], { origin: f.origin });
  await f.page.addInitScript(() => {
    const start = MediaRecorder.prototype.start;
    MediaRecorder.prototype.start = function (...args) {
      this.addEventListener('dataavailable', ({ data }) => {
        if (data.size) window.audioSampled = true;
      });
      return start.apply(this, args);
    };
  });
  await openChat(f);
  await button(f.page, 'Gravar áudio').click();
  await visible(f.page.getByText('Gravando… até 30 segundos.'));
  assert.equal(await f.calls.filter(({ route }) => route === '/v1/doctor/message').length, 1);
  await f.page.waitForFunction(() => window.audioSampled === true);
  await button(f.page, 'Parar gravação').click();
  await visible(f.page.getByText('Áudio pronto para enviar.'));
  await button(f.page, 'Enviar').click();
  await visible(f.page.getByText('Mensagem de voz', { exact: true }));
  await visible(f.page.getByText('Olá! Posso te ajudar a escolher.', { exact: true }).nth(1));
  const messages = f.calls.filter(({ route }) => route === '/v1/doctor/message');
  assert.equal(messages[1].body.inviteCode, 'valid');
  assert.match(messages[1].body.turnId, TURN);
  assert.notEqual(messages[1].body.turnId, messages[0].body.turnId);
  assert.match(messages[1].body.audio.mimeType, /^audio\//);
  const length = Buffer.from(messages[1].body.audio.data, 'base64').length;
  assert.ok(length > 0 && length <= 512 * 1024);
  f.clean();
});

test('updates live deployment stages from the stream, plays the Ark flight and opens the workspace', async (t) => {
  let stream;
  let closed = false;
  const f = await fixture(t, {
    reducedMotion: 'no-preference',
    deployStream(res) {
      stream = res;
      res.once('close', () => { closed = true; });
      res.write(frame('progress', progress(1, 18)));
    },
  });
  const { page } = f;
  await f.open();
  await visible(page.locator('[data-ark-splash]'));
  await button(page, 'Pular abertura →').click();
  await button(page, 'Começar').click();
  await button(page, 'Instalar Automagik').click();
  const meter = page.getByRole('progressbar', { name: 'Progresso da instalação' });
  await visible(meter);
  assert.equal(await meter.getAttribute('value'), '18');
  assert.equal(await page.locator('[aria-current=step]').textContent(), 'Preparando seu espaço');
  const installCalls = f.calls.filter(({ route }) => /^\/v1\/(templates|projects)/.test(route));
  assert.deepEqual(installCalls.map(({ route, method, body }) => [route, method, body]), [
    ['/v1/templates', 'GET', undefined],
    ['/v1/projects', 'POST', { inviteCode: 'valid', templateId: 'automagik' }],
    ['/v1/projects/workspace-1/deploys', 'POST', {}],
    ['/v1/projects/workspace-1/deploys/deploy-1/stream', 'GET', undefined],
  ]);
  assert.ok(installCalls[1].key && installCalls[2].key && installCalls[1].key !== installCalls[2].key);
  stream.write(frame('progress', progress(2, 56)));
  await visible(page.getByText('Passo 2 de 4'));
  assert.equal(await meter.getAttribute('value'), '56');
  assert.equal(await page.locator('[aria-current=step]').textContent(), 'Montando seu Automagik');
  assert.equal(await page.locator('.deploy-stages li[data-complete]').count(), 1);
  stream.write(frame('progress', progress(4, 100)));
  await visible(page.getByText('Passo 4 de 4'));
  assert.equal(await meter.getAttribute('value'), '100');
  stream.write(frame('ready', ready()));
  await visible(page.locator('.launch-flight'));
  const open = page.getByRole('link', { name: 'Abrir Automagik ↗' });
  await visible(open);
  assert.equal(await open.getAttribute('href'), example);
  assert.equal(await open.getAttribute('rel'), 'noopener noreferrer');
  assert.ok(closed, 'The browser cancels the SSE connection after the terminal frame');
  f.clean();

  f.allowed.set(example, { body: 'Automagik' });
  const popup = f.context.waitForEvent('page');
  await open.click();
  const workspace = await popup;
  await workspace.waitForLoadState();
  assert.equal(workspace.url(), example);
  assert.equal(await workspace.evaluate(() => window.opener), null);
  f.clean([example]);
});

test('reports a confirmed zero-charge failure and retries on the same project', async (t) => {
  const f = await fixture(t, {
    viewport: { width: 390, height: 844 },
    deployStream(res, id) {
      if (id === 'deploy-1') {
        res.end(frame('progress', progress(2, 48)) + frame('failed', {
          chargedCredits: 0,
          card: card('ErrorRecoveryCard', { error: 'A instalação foi interrompida.', recovery: 'Tente novamente.' }),
        }));
      } else {
        res.end(frame('ready', ready()));
      }
    },
  });
  await openChat(f);
  await button(f.page, 'Instalar Automagik').click();
  await visible(heading(f.page, 'Instalação pausada'));
  await visible(f.page.getByText('Nenhum crédito foi cobrado por esta tentativa.'));
  await noOverflow(f.page);
  await button(f.page, 'Tentar de novo').click();
  await visible(f.page.getByRole('link', { name: 'Abrir Automagik ↗' }));
  const attempts = f.calls.filter(({ route, method }) => method === 'POST' && route.endsWith('/deploys'));
  assert.deepEqual(attempts.map(({ body }) => body), [{}, { retryOf: 'deploy-1' }]);
  assert.ok(attempts[0].key && attempts[1].key && attempts[0].key !== attempts[1].key);
  assert.equal(f.calls.filter(({ route }) => route === '/v1/projects').length, 1);
  await noOverflow(f.page);
  f.clean();
});

test('rejects oversized lines and event buffers and reconnects without starting or billing another deploy', async (t) => {
  let streams = 0;
  const f = await fixture(t, {
    deployment: { projectId: 'workspace-1', deployId: 'deploy-1' },
    deployStream(res) {
      streams++;
      if (streams === 1) {
        res.write('data: ' + 'a'.repeat(16_385));
      } else if (streams === 2) {
        res.write(('data: ' + 'a'.repeat(15_000) + '\n').repeat(5));
      } else {
        res.end(frame('ready', ready()));
      }
    },
  });
  await openChat(f);
  for (let attempt = 0; attempt < 2; attempt++) {
    await visible(f.page.getByText('Perdi a conexão com a instalação.'));
    assert.equal(await f.page.getByText('Nenhum crédito foi cobrado por esta tentativa.').count(), 0);
    await button(f.page, 'Reconectar').click();
  }
  await visible(f.page.getByRole('link', { name: 'Abrir Automagik ↗' }));
  assert.equal(f.calls.filter(({ route }) => route === '/v1/projects/workspace-1/deploys/deploy-1/stream').length, 3);
  assert.equal(f.calls.filter(({ route, method }) => method === 'POST' && route.startsWith('/v1/projects')).length, 0);
  f.clean();
});

test('uses the same idempotency key after an ambiguous start response', async (t) => {
  const f = await fixture(t, {
    deployStart(res, count) {
      return json(res, 202, count === 1 ? {} : { id: 'deploy-1' });
    },
  });
  await openChat(f);
  await button(f.page, 'Instalar Automagik').click();
  await visible(f.page.getByText('Não consegui confirmar o início da instalação.'));
  await button(f.page, 'Tentar de novo').click();
  await visible(f.page.getByRole('link', { name: 'Abrir Automagik ↗' }));
  const attempts = f.calls.filter(({ route }) => route === '/v1/projects/workspace-1/deploys');
  assert.equal(attempts.length, 2);
  assert.ok(attempts[0].key);
  assert.equal(attempts[0].key, attempts[1].key);
  f.clean();
});

test('aborts pending Doctor and deployment streams when the invitee navigates away', async (t) => {
  const closed = new Set();
  const f = await fixture(t, {
    deployment: { projectId: 'workspace-1', deployId: 'deploy-1' },
    deployStream(res) {
      res.once('close', () => closed.add('deploy'));
      res.write(frame('progress', progress(1, 15)));
    },
    doctorStream(res) {
      res.once('close', () => closed.add('doctor'));
      res.write(frame('text', { text: 'Em conversa' }));
      return true;
    },
  });
  await f.open();
  await button(f.page, 'Começar').click();
  await visible(f.page.getByText('Em conversa'));
  await visible(f.page.getByText('Passo 1 de 4'));
  assert.equal(closed.size, 0);
  await f.open('used');
  await visible(heading(f.page, 'Convite já usado'));
  for (let retry = 0; closed.size < 2 && retry < 100; retry++) await pause(20);
  assert.deepEqual([...closed].sort(), ['deploy', 'doctor']);
  f.clean();
});

test('renders hostile invite, text and card payloads as inert text and blocks unsafe workspace URLs', async (t) => {
  for (const url of ['javascript:alert(1)', 'data:text/html,<script>alert(1)</script>']) {
    const f = await fixture(t, {
      inviteeName: markup,
      doctorStream(res) {
        res.end(frame('text', { text: markup }) +
          frame('card', card('OpenProductCard', { title: markup, product: 'Automagik' })) +
          frame('card', card('OpenProductCard', { title: 'Link indevido', url })) +
          frame('card', card('FamilyMenuCard', { items: ['Automagik'] })) + frame('done', {}));
        return true;
      },
      deployStream(res) { res.end(frame('ready', ready(url))); },
    });
    await f.open();
    await visible(heading(f.page, 'Oi, ' + markup + '! Boas-vindas ao Arca.'));
    await button(f.page, 'Começar').click();
    await visible(heading(f.page, markup));
    await visible(f.page.getByText(markup, { exact: true }).first());
    await button(f.page, 'Instalar Automagik').click();
    await visible(f.page.getByText('O endereço do seu espaço está indisponível.'));
    assert.equal(await f.page.locator('#conversation script, #conversation img, #conversation a').count(), 0);
    assert.equal(await heading(f.page, 'Link indevido').count(), 0);
    assert.equal(await f.page.evaluate(() => window.executed), undefined);
    f.clean();
  }
});

test('fits desktop and mobile in both themes and serves fonts, styles and Ark assets locally', async (t) => {
  for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
    const f = await fixture(t, { viewport, colorScheme: 'dark', authenticated: false });
    const { page } = f;
    await f.open();
    await visible(heading(page, 'Oi, Ana! Boas-vindas ao Arca.'));
    await noOverflow(page);
    const html = page.locator('html');
    assert.equal(await html.getAttribute('data-theme'), 'dark');
    await button(page, 'Tema escuro').click();
    assert.equal(await html.getAttribute('data-theme'), 'light');
    await button(page, 'Começar').click();
    await visible(heading(page, 'Confirme sua identidade'));
    await visible(page.getByRole('link', { name: 'Entrar com digital ou Face ID ↗' }));
    await noOverflow(page);
    await button(page, 'Tema escuro').click();
    assert.equal(await html.getAttribute('data-theme'), 'dark');
    await noOverflow(page);
    await button(page, 'Tema escuro').click();
    await page.reload();
    await visible(heading(page, 'Oi, Ana! Boas-vindas ao Arca.'));
    assert.equal(await html.getAttribute('data-theme'), 'light');
    f.authorize();
    await button(page, 'Começar').click();
    await visible(heading(page, 'Família Automagik'));
    await noOverflow(page);
    await button(page, 'Tema escuro').click();
    await noOverflow(page);

    assert.deepEqual(await page.evaluate(async () => {
      await document.fonts.ready;
      return [...document.fonts].map((font) => [font.family.replaceAll('"', ''), font.status]);
    }), [['Fredoka', 'loaded'], ['DM Sans', 'loaded']]);
    for (const asset of [
      '/invitee/', '/invitee/app.css', '/invitee/app.js', '/shared/tokens.css', '/shared/arca-ds.css',
      '/shared/arca-ark/arca-ark-flight.js', '/shared/arca-ark/arca-ark-splash.js',
      '/shared/arca-ark/arca-ark-horizontal.svg', '/shared/fonts/fredoka-latin.woff2',
      '/shared/fonts/dm-sans-latin.woff2',
    ]) assert.ok(f.loaded.has(asset), asset);
    f.clean();
  }
});
