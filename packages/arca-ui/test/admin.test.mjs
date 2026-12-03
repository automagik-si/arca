import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname } from 'node:path';
import { after, before, test } from 'node:test';

import { chromium } from 'playwright';
import { identityUrl, logEvents, parseMinor } from '../src/admin/app.js';

const dist = new URL('../dist/', import.meta.url);
const mime = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript',
  '.png': 'image/png', '.svg': 'image/svg+xml', '.woff2': 'font/woff2',
};
const hostile = '<img src="/unexpected" onerror="window.injected=1"><script>window.injected=1</script>';
const omitted = 'unexpected-setting-value';

const tabs = [
  ['Visão Geral', 'overview', 'Nós online', 'Ainda não há dados da frota.'],
  ['Nós', 'nodes', 'Nós da frota', 'Nenhum nó cadastrado.'],
  ['Workloads', 'workloads', 'Workloads', 'Nenhum workload cadastrado.'],
  ['Incidentes', 'incidents', 'Incidentes', 'Nenhum incidente registrado.'],
  ['Precificação', 'prices', 'Matriz de precificação', 'Nenhuma oferta cadastrada.'],
  ['Clientes', 'customers', 'Clientes', 'Nenhum cliente cadastrado.'],
  ['Convites', 'invites', 'Convites', 'Nenhum convite criado.'],
  ['Configurações', 'settings', 'Limites globais', 'Nenhum segredo informado.'],
];

let browser;
before(async () => { browser = await chromium.launch(); });
after(async () => { await browser?.close(); });

function fixtures() {
  const telemetry = { cpu: 64, ram: 58, disk: 33, gpu: 25 };
  return {
    overview: {
      nodes: { online: 2, total: 2 }, workloads: { running: 1, total: 1 }, activeIncidents: 1,
      finance: { currency: 'BRL', mrrMinor: 150_000, opexMinor: 100_000, marginPercent: 33.33 },
      health: [{ label: 'Control plane', state: 'healthy', detail: 'Última leitura disponível' }],
      statusCard: { root: 'status', elements: { status: {
        type: 'ServiceActionCard', props: { title: 'Sincronização', status: 'Atualizada' },
      } } },
    },
    nodes: { items: ['node-a', 'node-b'].map((id) => ({ id, name: id, role: 'Dedicado', status: 'online', telemetry })) },
    workloads: { items: [{
      id: 'workload-1', name: hostile, project: 'project-1', tenantId: 'tenant-1', tenantName: 'tenant-1',
      nodeId: 'node-a', nodeName: 'node-a', status: 'running', vcpu: 2, ramGiB: 4,
    }] },
    incidents: { items: [
      { id: 'incident-1', title: hostile, severity: 'critical', status: 'open', source: 'node-a',
        description: 'O workload parou de responder.', startedAt: '2026-01-01T00:00:00Z' },
      { id: 'incident-2', title: 'Atraso de métricas', severity: 'info', status: 'resolved', source: 'node-b',
        description: 'Leituras atualizadas.', startedAt: '2026-01-01T01:00:00Z' },
    ] },
    prices: { revision: '1', items: [
      { id: 'offer-1', name: 'Oferta 1', description: '2 vCPU', basis: 'assumed',
        prices: { USD: { costMinor: 300, monthlyMinor: 450 }, BRL: { costMinor: 1500, monthlyMinor: 2250 } } },
      { id: 'offer-2', name: 'Oferta 2', description: '4 vCPU', basis: 'confirmed',
        prices: { USD: { costMinor: 500, monthlyMinor: 750 }, BRL: { costMinor: 2500, monthlyMinor: 3750 } } },
    ] },
    customers: { items: [{ id: 'tenant-1', name: hostile, status: 'active', currency: 'USD', balanceMinor: 1000 }],
      ptax: { id: 'ptax-1', date: '2026-01-01', brlPerUsd: 5 } },
    'customers/tenant-1/ledger': { items: [{
      id: 'entry-1', description: 'Crédito inicial', amountMinor: 1000, balanceMinor: 1000, createdAt: '2026-01-01T00:00:00Z',
    }] },
    invites: { items: [] },
    settings: {
      projectLimit: 5, secretPresence: { identity: true, workspaceKeys: false, billing: omitted, another: omitted },
      value: omitted,
    },
  };
}

const json = (response, status, value) => {
  response.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  response.end(JSON.stringify(value));
};

async function fixture(t, options = {}) {
  const data = fixtures();
  const requests = [];
  const external = [];
  const consoleErrors = [];
  const pageErrors = [];
  const unexpected = [];
  const failures = new Map();
  const receipts = new Map();
  const lostReplies = new Set();
  const assets = new Set();
  const streams = { opened: 0, closed: 0 };
  let belowCostConflict = false;

  function mutate(path, body) {
    const node = data.nodes.items[0];
    const workload = data.workloads.items[0];
    const customer = data.customers.items[0];
    switch (path) {
      case 'nodes/pair':
        data.nodes.items.push({ ...node, id: 'node-c', name: 'node-c' });
        return;
      case 'nodes/node-a/drain':
        node.status = 'draining';
        return;
      case 'workloads/workload-1/restart':
        workload.status = 'starting';
        return;
      case 'workloads/workload-1/move':
        workload.nodeId = workload.nodeName = body.targetNodeId;
        return;
      case 'prices/publish':
        for (const { skuId, currency, monthlyMinor } of body.overrides) {
          data.prices.items.find((item) => item.id === skuId).prices[currency].monthlyMinor = monthlyMinor;
        }
        data.prices.revision = '2';
        return;
      case 'customers/tenant-1/credits': {
        const amountMinor = Math.round(body.amountBrlMinor / data.customers.ptax.brlPerUsd);
        customer.balanceMinor += amountMinor;
        data['customers/tenant-1/ledger'].items.unshift({
          id: 'entry-2', description: 'Crédito concedido', amountMinor, balanceMinor: customer.balanceMinor,
          createdAt: '2026-01-01T01:00:00Z', ptaxDate: data.customers.ptax.date,
        });
        return;
      }
      case 'invites':
        data.invites.items.push({ ...body, id: 'invite-1', status: 'pending',
          expiresAt: '2026-02-01T00:00:00Z', link: 'https://example.com/invite/invite-1' });
        return;
      case 'workspace-keys/rotate':
        data.settings.secretPresence.workspaceKeys = true;
        return;
      default:
        throw new Error('Unexpected write: ' + path);
    }
  }

  async function serve(request, response) {
    const path = new URL(request.url, 'http://localhost').pathname;
    if (!path.startsWith('/admin/api/')) {
      const filename = path === '/admin' || path === '/admin/' ? 'admin/index.html' : path.slice(1);
      if (/^(admin|shared)\/[a-zA-Z0-9./-]+$/.test(filename) && !filename.includes('..')) {
        const contents = await readFile(new URL(filename, dist));
        assets.add(filename);
        response.writeHead(200, { 'Content-Type': mime[extname(filename)] });
        response.end(contents);
        return;
      }
      throw new Error('Unexpected asset: ' + path);
    }

    const route = path.slice('/admin/api/'.length);
    const method = request.method;
    const key = request.headers['idempotency-key'];
    let body;
    if (method === 'POST') {
      assert.equal(request.headers['content-type'], 'application/json');
      assert.match(key, /^[0-9a-f-]{36}$/);
      const parts = [];
      for await (const chunk of request) parts.push(chunk);
      body = JSON.parse(Buffer.concat(parts));
    }
    requests.push({ method, route, body, key });

    if (failures.has(route)) {
      const { status, error } = failures.get(route);
      json(response, status, { error });
    } else if (route === 'session') {
      json(response, 200, { data: { role: 'owner' } });
    } else if (route === 'workloads/workload-1/logs') {
      streams.opened++;
      response.writeHead(200, { 'Content-Type': 'text/event-stream' });
      response.write(': heartbeat\n\n');
      for (let index = 0; index < 205; index++) {
        response.write('event: log\ndata: ' + JSON.stringify({ line: 'line-' + String(index).padStart(3, '0') }) + '\n\n');
      }
      const live = setTimeout(() => response.write('event: log\ndata: ' + JSON.stringify({ line: hostile }) + '\n\n'), 50);
      response.on('close', () => {
        clearTimeout(live);
        streams.closed++;
      });
    } else if (method === 'GET' && Object.hasOwn(data, route)) {
      json(response, 200, { data: data[route] });
    } else if (method === 'POST') {
      if (route === 'prices/publish' && belowCostConflict && !body.overrideBelowCost) {
        json(response, 409, { error: { code: 'OverrideBelowCost', message: 'Confirme o preço abaixo do custo.' } });
        return;
      }
      const fingerprint = JSON.stringify({ route, body });
      if (receipts.has(key)) {
        assert.equal(receipts.get(key), fingerprint);
      } else {
        mutate(route, body);
        receipts.set(key, fingerprint);
      }
      if (lostReplies.delete(route)) {
        json(response, 503, { error: { code: 'Unavailable', message: 'Resposta indisponível.' } });
      } else {
        json(response, 200, { data: { accepted: true } });
      }
    } else {
      throw new Error('Unexpected endpoint: ' + method + ' ' + route);
    }
  }

  const server = createServer((request, response) => {
    serve(request, response).catch((reason) => {
      unexpected.push(reason.message);
      if (!response.headersSent) json(response, 500, { error: { code: 'InternalError' } });
      else response.end();
    });
  });
  await new Promise((resolve) => server.listen(0, 'localhost', resolve));
  const url = 'http://localhost:' + server.address().port;
  const context = await browser.newContext({
    viewport: options.viewport ?? { width: 1440, height: 900 },
    colorScheme: 'light',
    permissions: ['clipboard-read', 'clipboard-write'],
  });
  t.after(async () => {
    await context.close();
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    assert.deepEqual(unexpected, []);
    assert.deepEqual(pageErrors, []);
    assert.deepEqual(external, []);
    const expected = options.expectedHttpErrors ?? [];
    assert.deepEqual(consoleErrors.filter((message) =>
      !expected.some((status) => message.includes('status of ' + status))),
    []);
  });
  const page = await context.newPage();
  page.on('request', (request) => {
    if (new URL(request.url()).origin !== url) external.push(request.url());
  });
  page.on('pageerror', (error) => pageErrors.push(error.message));
  page.on('console', (message) => {
    if (message.type() === 'error') consoleErrors.push(message.text());
  });
  return {
    page, data, assets, requests, streams, failures, lostReplies,
    requirePriceConfirmation() { belowCostConflict = true; },
    open: (path = '/admin') => page.goto(url + path),
    posts: (route) => requests.filter((entry) => entry.route === route && entry.method === 'POST'),
  };
}

function nav(page, label) {
  return page.getByRole('navigation').getByRole('button', { name: label, exact: true });
}

function dialog(page, name) {
  return page.getByRole('dialog', { name, exact: true });
}

async function present(locator) {
  await locator.waitFor({ state: 'visible' });
}

async function confirm(page, title, button = 'Confirmar') {
  await dialog(page, title).getByRole('button', { name: button, exact: true }).click();
}

async function noOverflow(page) {
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  const overflow = await page.evaluate(() => ({
    document: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    body: document.body.scrollWidth - document.documentElement.clientWidth,
  }));
  assert.deepEqual(overflow, { document: 0, body: 0 });
}

function bodyFrom(chunks) {
  const encoder = new TextEncoder();
  return new ReadableStream({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  });
}

test('minor units parse PT-BR decimal inputs without accepting exponent or ambiguous grouping', () => {
  assert.equal(parseMinor(' 50,05 '), 5005);
  assert.equal(parseMinor('50.5'), 5050);
  assert.equal(parseMinor('0'), 0);
  assert.equal(parseMinor('999999999.99'), 99_999_999_999);
  for (const invalid of ['1e3', '-1', '1.000', '1.234,50', '1000000000', '']) {
    assert.equal(parseMinor(invalid), null);
  }
});

test('identity URLs are restricted to the HTTPS provider origin', () => {
  const origin = 'https://id.automagik.si';
  assert.equal(identityUrl(origin + '/sign-in?return=admin'), origin + '/sign-in?return=admin');
  for (const invalid of ['javascript:alert(1)', 'https://example.com/', 'https://id.automagik.si.example.com/',
    'http://id.automagik.si/', 'https://example.com@id.automagik.si/']) {
    assert.equal(identityUrl(invalid), origin + '/');
  }
});

test('SSE parser reads chunked CRLF, ignores heartbeat comments, and limits event and line size', async () => {
  const longLine = 'x'.repeat(5000);
  const events = bodyFrom([': heartbeat\r\n\r\nevent: ', 'log\r\ndata: {"line": "linha"}\r', '\n\r\n',
    'event: log\ndata: ' + JSON.stringify({ line: longLine }) + '\n\nevent: end\ndata: {}\n\n']);
  const lines = await Array.fromAsync(logEvents(events));
  assert.equal(lines[0], 'linha');
  assert.equal(lines[1], longLine.slice(0, 4096));
  await assert.rejects(Array.fromAsync(logEvents(bodyFrom(['data: ' + 'x'.repeat(17_000)]))), /acima do limite/);
  await assert.rejects(Array.fromAsync(logEvents(bodyFrom([': heartbeat\n\n']))), /interrompido/);
});

test('403 refuses a non-owner before fetching fleet information', async (t) => {
  const mock = await fixture(t, { expectedHttpErrors: [403] });
  mock.failures.set('session', { status: 403, error: { code: 'Forbidden' } });
  await mock.open();
  await present(mock.page.getByRole('heading', { name: 'Acesso restrito' }));
  await present(mock.page.getByText('Somente o proprietário pode acessar a administração.'));
  assert.equal(await mock.page.getByRole('navigation').count(), 0);
  assert.deepEqual(mock.requests.map(({ route }) => route), ['session']);
});

test('401 shows an explicit Automagik ID sign-in link without initiating a redirect', async (t) => {
  const mock = await fixture(t, { expectedHttpErrors: [401] });
  mock.failures.set('session', {
    status: 401, error: { code: 'Unauthenticated', signInUrl: 'https://example.com/' },
  });
  await mock.open();
  const link = mock.page.getByRole('link', { name: 'Entrar com Automagik ID' });
  await present(link);
  assert.equal(await link.getAttribute('href'), 'https://id.automagik.si/');
  assert.match(mock.page.url(), /\/admin$/);
  assert.deepEqual(mock.requests.map(({ route }) => route), ['session']);
});

test('desktop shows fleet data and handles pairing and draining nodes', async (t) => {
  const mock = await fixture(t);
  const { page } = mock;
  await mock.open();
  await present(page.getByText('Nós online'));
  await present(page.getByRole('heading', { name: 'Receita e Opex (30 dias)' }));
  await present(page.getByRole('heading', { name: 'Sincronização' }));
  await present(page.getByText('Saudável', { exact: true }));
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  for (const name of ['shared/tokens.css', 'shared/arca-ds.css', 'shared/arca-ark/arca-ark-horizontal.svg',
    'shared/fonts/fredoka-latin.woff2', 'shared/fonts/dm-sans-latin.woff2']) {
    assert.ok(mock.assets.has(name), name);
  }
  await noOverflow(page);

  await nav(page, 'Nós').click();
  await present(page.getByRole('progressbar', { name: 'GPU de node-a' }));
  await page.getByRole('button', { name: 'Parear nó' }).click();
  const pair = dialog(page, 'Parear nó');
  await pair.getByLabel('Link de pareamento').fill('iroh://pair/example');
  await confirm(page, 'Parear nó', 'Parear');
  await present(page.getByText('node-c', { exact: true }));
  assert.deepEqual(mock.posts('nodes/pair').map(({ body }) => body), [{ pairingLink: 'iroh://pair/example' }]);

  const row = page.getByRole('row').filter({ hasText: 'node-a' });
  await row.getByRole('button', { name: 'Drenar' }).click();
  await confirm(page, 'Drenar nó');
  await present(row.getByText('Drenando', { exact: true }));
  assert.deepEqual(mock.posts('nodes/node-a/drain').map(({ body }) => body), [{}]);
});

test('workloads use bounded live SSE, abort on leaving, and support restart and move', async (t) => {
  const mock = await fixture(t);
  const { page } = mock;
  await mock.open();
  await nav(page, 'Workloads').click();
  await present(page.getByText(hostile, { exact: true }));
  const row = page.getByRole('row').filter({ hasText: hostile });
  await row.getByRole('button', { name: 'Logs' }).click();
  const output = page.getByLabel('Linhas de log');
  await present(output);
  await page.waitForFunction((text) => document.querySelector('pre')?.textContent.endsWith(text), hostile);
  const lines = (await output.textContent()).split('\n');
  assert.equal(lines.length, 200);
  assert.equal(lines[0], 'line-006');
  assert.equal(lines.at(-1), hostile);
  assert.equal(await page.evaluate(() => window.injected), undefined);
  assert.equal(await page.locator('#content img, #details img, #content script, #details script').count(), 0);
  await noOverflow(page);
  await nav(page, 'Visão Geral').click();
  await output.waitFor({ state: 'detached' });
  await present(page.getByText('Nós online'));
  await nav(page, 'Workloads').click();
  await row.getByRole('button', { name: 'Reiniciar' }).click();
  await confirm(page, 'Reiniciar workload');
  await present(row.getByText('Iniciando', { exact: true }));
  assert.equal(mock.streams.opened, 1);
  assert.equal(mock.streams.closed, 1);
  assert.deepEqual(mock.posts('workloads/workload-1/restart').map(({ body }) => body), [{}]);

  await row.getByRole('button', { name: 'Mover nó' }).click();
  await dialog(page, 'Mover workload').getByLabel('Nó de destino').selectOption('node-b', { timeout: 5000 });
  await confirm(page, 'Mover workload', 'Mover');
  await present(row.getByText('node-b', { exact: true }));
  assert.deepEqual(mock.posts('workloads/workload-1/move').map(({ body }) => body), [{ targetNodeId: 'node-b' }]);
});

test('incident severity filter and detail drawer render hostile titles as text', async (t) => {
  const { page, open } = await fixture(t);
  await open();
  await nav(page, 'Incidentes').click();
  await present(page.getByText(hostile, { exact: true }));
  await page.getByLabel('Severidade', { exact: true }).selectOption('critical');
  assert.equal(await page.getByText('Atraso de métricas', { exact: true }).count(), 0);
  await page.getByRole('button', { name: 'Ver detalhes' }).click();
  await present(page.getByRole('heading', { name: 'Incidente · ' + hostile, exact: true }));
  await present(page.getByText('O workload parou de responder.'));
  assert.equal(await page.evaluate(() => window.injected), undefined);
  assert.equal(await page.locator('#content img, #details img, #content script, #details script').count(), 0);
  await page.getByRole('button', { name: 'Fechar painel' }).click();
  assert.equal(await page.getByRole('complementary').count(), 0);
});

test('pricing switches currencies and requires explicit confirmation of a below-cost override', async (t) => {
  const mock = await fixture(t);
  const { page } = mock;
  await mock.open();
  await nav(page, 'Precificação').click();
  await present(page.getByText('Assumido', { exact: true }));
  await present(page.getByText('Confirmado', { exact: true }));
  assert.match(await page.getByRole('table', { name: 'Matriz de precificação' }).innerText(), /US\$\s*4,50/);
  await page.getByRole('button', { name: 'BRL', exact: true }).click();
  assert.match(await page.getByRole('table', { name: 'Matriz de precificação' }).innerText(), /R\$\s*22,50/);
  const offer = page.getByRole('row').filter({ hasText: 'Oferta 1' });
  await offer.getByRole('button', { name: 'Editar preço' }).click();
  await dialog(page, 'Editar preço').getByLabel('Preço mensal (BRL)').fill('12,50');
  await confirm(page, 'Editar preço', 'Aplicar ao rascunho');
  await present(page.getByText('OverrideBelowCost', { exact: true }));

  await page.getByRole('button', { name: 'USD', exact: true }).click();
  await page.getByRole('button', { name: 'Publicar preços' }).click();
  const publish = dialog(page, 'Publicar preços');
  await confirm(page, 'Publicar preços', 'Publicar');
  assert.equal(mock.posts('prices/publish').length, 0);
  await publish.getByLabel('Confirmo a publicação abaixo do custo').check();
  await confirm(page, 'Publicar preços', 'Publicar');
  await present(page.getByText('Preços publicados.', { exact: true }));
  await present(page.getByText('Versão 2', { exact: true }));
  assert.deepEqual(mock.posts('prices/publish').map(({ body }) => body), [{
    revision: '1', overrides: [{ skuId: 'offer-1', currency: 'BRL', monthlyMinor: 1250 }], overrideBelowCost: true,
  }]);
});

test('server-side OverrideBelowCost opens confirmation and does not automatically retry', async (t) => {
  const mock = await fixture(t, { expectedHttpErrors: [409] });
  const { page } = mock;
  mock.requirePriceConfirmation();
  await mock.open();
  await nav(page, 'Precificação').click();
  await page.getByRole('button', { name: 'Publicar preços' }).click();
  await confirm(page, 'Publicar preços', 'Publicar');
  const publish = dialog(page, 'Publicar preços');
  await present(publish.getByRole('alert').getByText('Confirme o preço abaixo do custo.'));
  assert.equal(mock.posts('prices/publish').length, 1);
  await publish.getByLabel('Confirmo a publicação abaixo do custo').check();
  await confirm(page, 'Publicar preços', 'Publicar');
  await present(page.getByText('Preços publicados.', { exact: true }));
  assert.deepEqual(mock.posts('prices/publish').map(({ body }) => body.overrideBelowCost), [false, true]);
});

test('customer PTAX credit retries an unchanged submission once and updates balance and ledger', async (t) => {
  const mock = await fixture(t, { expectedHttpErrors: [503] });
  const { page } = mock;
  mock.lostReplies.add('customers/tenant-1/credits');
  await mock.open();
  await nav(page, 'Clientes').click();
  await present(page.getByText(hostile, { exact: true }));
  await page.getByRole('button', { name: 'Histórico' }).click();
  await present(page.getByText('Crédito inicial'));
  await page.getByRole('button', { name: 'Fechar painel' }).click();
  await page.getByRole('button', { name: 'Conceder crédito' }).click();
  const grant = dialog(page, 'Conceder crédito');
  await present(grant.getByText(/PTAX BCB de 2026-01-01/));
  await grant.getByLabel('Valor em BRL').fill('50,00');
  await present(grant.getByText(/Crédito estimado US\$\s*10,00/));
  await confirm(page, 'Conceder crédito', 'Conceder');
  await present(grant.getByText('Resposta indisponível.'));
  await confirm(page, 'Conceder crédito', 'Conceder');
  await present(page.getByRole('table', { name: 'Clientes' }).getByText(/US\$\s*20,00/));
  const posts = mock.posts('customers/tenant-1/credits');
  assert.deepEqual(posts.map(({ body }) => body), Array(2).fill({ amountBrlMinor: 5000, ptaxId: 'ptax-1' }));
  assert.equal(posts[0].key, posts[1].key);
  await page.getByRole('button', { name: 'Histórico' }).click();
  await present(page.getByText('PTAX de 2026-01-01'));
  assert.equal(mock.data['customers/tenant-1/ledger'].items.length, 2);
  assert.equal(await page.locator('#content img, #content script').count(), 0);
  assert.equal(await page.evaluate(() => window.injected), undefined);
});

test('invite creation includes single-use credit and Automagik selection, then copies the link', async (t) => {
  const mock = await fixture(t);
  const { page } = mock;
  await mock.open();
  await nav(page, 'Convites').click();
  await present(page.getByText('Nenhum convite criado.'));
  await page.getByLabel('Nome do destinatário').fill('example.com');
  await page.getByLabel('Crédito de uso único (BRL)').fill('35,25');
  await page.getByLabel('Criar Automagik').check();
  await page.getByRole('button', { name: 'Criar convite' }).click();
  await present(page.getByText('Convite criado.'));
  const row = page.getByRole('row').filter({ hasText: 'example.com' });
  await present(row.getByText('Sim', { exact: true }));
  await row.getByRole('button', { name: 'Copiar link' }).click();
  await present(page.getByText('Link copiado.'));
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'https://example.com/invite/invite-1');
  assert.deepEqual(mock.posts('invites').map(({ body }) => body), [{
    name: 'example.com', creditBrlMinor: 3525, createAutomagik: true,
  }]);
});

test('settings only display boolean secret presence and require confirmation to rotate keys', async (t) => {
  const mock = await fixture(t);
  const { page } = mock;
  await mock.open();
  await nav(page, 'Configurações').click();
  await present(page.getByText('Projetos por conta'));
  const keys = page.getByRole('row').filter({ hasText: 'Chaves de workspace' });
  await present(keys.getByText('Ausente', { exact: true }));
  assert.equal(await page.getByText(omitted).count(), 0);
  await page.getByRole('button', { name: 'Rotacionar chaves' }).click();
  await confirm(page, 'Rotacionar chaves de workspace');
  await present(keys.getByText('Configurado', { exact: true }));
  assert.deepEqual(mock.posts('workspace-keys/rotate').map(({ body }) => body), [{}]);
});

test('every tab supports loading, retryable API failures, and empty results', async (t) => {
  const mock = await fixture(t, { expectedHttpErrors: [503] });
  const { page } = mock;
  for (const [, route] of tabs) {
    mock.failures.set(route, { status: 503, error: { code: 'Unavailable', message: 'Serviço indisponível.' } });
    mock.data[route] = { items: [] };
  }
  mock.data.overview = null;
  mock.data.prices.revision = '1';
  mock.data.settings = {};
  const { promise: held, resolve: release } = Promise.withResolvers();
  const { promise: reached, resolve: requestReached } = Promise.withResolvers();
  const { promise: continued, resolve: requestContinued } = Promise.withResolvers();
  await page.route('**/admin/api/overview', async (route) => {
    requestReached();
    await held;
    await route.continue();
    requestContinued();
  });
  await mock.open();
  await reached;
  await present(page.getByText('Carregando dados…'));
  assert.equal(await page.locator('#content').getAttribute('aria-busy'), 'true');
  release();
  await continued;
  await page.unroute('**/admin/api/overview');

  for (const [label, route, , emptyMessage] of tabs) {
    if (route !== 'overview') await nav(page, label).click();
    await present(page.getByRole('heading', { name: 'Falha ao carregar' }));
    mock.failures.delete(route);
    await page.getByRole('button', { name: 'Tentar novamente' }).click();
    await present(page.getByText(emptyMessage, { exact: true }));
    assert.equal(await page.locator('#content').getAttribute('aria-busy'), 'false');
  }
});

test('an expired session from the log stream closes the workspace and returns to sign-in', async (t) => {
  const mock = await fixture(t, { expectedHttpErrors: [401] });
  mock.failures.set('workloads/workload-1/logs', { status: 401, error: { code: 'Unauthenticated' } });
  await mock.open();
  await nav(mock.page, 'Workloads').click();
  await mock.page.getByRole('button', { name: 'Logs', exact: true }).click();
  await present(mock.page.getByRole('link', { name: 'Entrar com Automagik ID' }));
  assert.equal(await mock.page.getByRole('navigation').count(), 0);
  assert.equal(await mock.page.getByRole('complementary').count(), 0);
});

test('all tabs and detail surfaces fit desktop and mobile and the theme persists', async (t) => {
  const mock = await fixture(t, { viewport: { width: 390, height: 844 } });
  const { page } = mock;
  await mock.open('/admin/');
  await present(page.getByText('Nós online', { exact: true }));
  const theme = page.getByRole('button', { name: 'Tema escuro' });
  assert.equal(await page.locator('html').getAttribute('data-theme'), 'light');
  await theme.click();
  assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');
  assert.equal(await theme.getAttribute('aria-pressed'), 'true');
  await page.reload();
  await present(page.getByText('Nós online', { exact: true }));
  assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');

  for (const viewport of [{ width: 390, height: 844 }, { width: 1440, height: 900 }]) {
    await page.setViewportSize(viewport);
    for (const [label, route, indicator, emptyMessage] of tabs) {
      const tab = nav(page, label);
      await tab.click();
      assert.equal(await tab.getAttribute('aria-current'), 'page');
      if (route === 'overview') await present(page.getByText(indicator, { exact: true }));
      else if (route === 'settings') await present(page.getByRole('heading', { name: indicator, exact: true }));
      else if (route === 'invites') await present(page.getByText(emptyMessage, { exact: true }));
      else await present(page.getByRole('table', { name: indicator, exact: true }));
      await noOverflow(page);
      if (route === 'incidents') {
        await page.getByRole('button', { name: 'Ver detalhes' }).first().click();
        await present(page.getByRole('complementary'));
        await noOverflow(page);
        await page.getByRole('button', { name: 'Fechar painel' }).click();
      }
      if (route === 'nodes') {
        await page.getByRole('button', { name: 'Parear nó' }).click();
        await present(dialog(page, 'Parear nó'));
        await noOverflow(page);
        await page.keyboard.press('Escape');
      }
    }
    await theme.click();
    assert.equal(await page.locator('html').getAttribute('data-theme'), viewport.width === 390 ? 'light' : 'dark');
  }
});
