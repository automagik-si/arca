import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname } from 'node:path';
import { after, before, test } from 'node:test';
import { chromium } from 'playwright';

const dist = new URL('../dist/', import.meta.url);
const mime = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2',
  '.svg': 'image/svg+xml', '.png': 'image/png' };
const hostile = '<img src="/unexpected" onerror="window.ownerMarkup=1"><script>window.ownerMarkup=1</script>';
const signupId = 'account?new';
const signupPath = 'customers/account%3Fnew/approve';
const projectId = 'project#one';
const projectPath = 'projects/project%23one/remove';
const signIn = 'https://id.automagik.si/authorize?return=admin';
const ack = { accepted: true };

let browser;
let server;
let origin;
before(async () => {
  server = createServer(async (request, response) => {
    const path = new URL(request.url, 'http://localhost').pathname;
    const asset = path === '/admin' ? 'admin/index.html' : path.slice(1);
    try {
      assert.match(asset, /^(admin|shared)\/[A-Za-z0-9./-]+$/);
      assert.ok(!asset.includes('..'));
      const bytes = await readFile(new URL(asset, dist));
      response.writeHead(200, { 'Content-Type': mime[extname(asset)] });
      response.end(bytes);
    } catch {
      response.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, 'localhost', resolve));
  origin = 'http://localhost:' + server.address().port;
  browser = await chromium.launch();
});
after(async () => {
  await browser?.close();
  server?.closeAllConnections();
  if (server?.listening) await new Promise((resolve) => server.close(resolve));
});

function customer(id, name, status = 'active') {
  return { id, name, status, currency: 'USD', balanceMinor: 100 };
}

function fixtures() {
  const account = customer('account', 'Conta de teste');
  const project = { id: projectId, name: 'Projeto principal', state: 'ready' };
  return {
    overview: null,
    customers: { ptax: null, items: [customer(signupId, hostile, 'pending'), account] },
    'customers/account': { ...account, projects: [project] },
    requests: { requests: [
      { kind: 'person', customerId: signupId, displayName: hostile, requestedAt: '2026-12-01T12:00:00Z' },
      { kind: 'size', customerId: 'account', displayName: account.name, projectId: 'large', name: 'Projeto grande',
        size: { title: hostile, vcpu: 8, memoryGb: 16, diskGb: 80 } },
      { kind: 'size', customerId: 'account', displayName: account.name, projectId: 'extra', name: 'Projeto extra',
        size: { title: 'Grande' } },
      { kind: 'other', customerId: 'account', displayName: 'Tipo ignorado' },
    ] },
    removals: { removals: [
      { id: 'service-removal', customerId: 'account', displayName: account.name, project, service: hostile,
        parts: [{ title: 'Volume de dados' }] },
      { id: 'full-removal', customerId: 'another', displayName: 'Outra conta', service: null,
        project: { id: 'other-project', name: 'Outro projeto' }, byOwner: true },
    ] },
    invites: { items: [
      { id: 'pending', name: hostile, status: 'pending', link: 'https://example.com/invite' },
      { id: 'no-link', name: 'Convite sem link', status: 'pending', link: 'javascript:void(0)' },
      { id: 'used', name: 'Convite utilizado', status: 'used' },
    ] },
    settings: { projectLimit: 5, secretPresence: { workspaceKeys: true } },
    secrets: { secrets: [
      { name: 'tunnel_token', title: 'Token', set: false, needed: true, pendingRestart: false },
      { name: 'optional', title: hostile, onNode: true },
    ] },
  };
}

async function fixture(t, session = 'owner') {
  const data = fixtures();
  const writes = new Map();
  const requests = [];
  const problems = [];
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  t.after(async () => {
    await page.close();
    assert.deepEqual(problems, []);
  });
  page.on('pageerror', (error) => problems.push(error.message));
  page.on('request', (request) => {
    const url = new URL(request.url());
    if (url.origin !== origin || url.pathname === '/unexpected') problems.push(request.url());
  });
  await page.route('**/admin/api/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice('/admin/api/'.length);
    const method = request.method();
    const key = request.headers()['idempotency-key'];
    const body = request.postDataJSON();
    requests.push({ path, method, key, body });
    const reply = (status, json) => route.fulfill({ status, json });
    try {
      if (method === 'POST') {
        assert.equal(request.headers()['content-type'], 'application/json');
        assert.match(key, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
        assert.ok(writes.has(path), 'Unexpected write ' + path);
        const response = await writes.get(path)(body, key);
        if (response?.status) return reply(response.status, { error: response.error });
        return reply(200, { data: response ?? ack });
      }
      if (path === 'session') {
        if (session === 'non-owner') return reply(403, { error: { code: 'Forbidden' } });
        if (session === 'signed-out') return reply(401, { error: { code: 'Unauthenticated', signInUrl: signIn } });
        return reply(200, { data: { role: session } });
      }
      if (Object.hasOwn(data, path)) return reply(200, { data: data[path] });
      return reply(404, { error: { code: 'NotFound' } });
    } catch (error) {
      problems.push(error.message);
      return reply(500, { error: { code: 'Unavailable' } });
    }
  });
  writes.set('signout', (body) => {
    assert.deepEqual(body, {});
    session = 'signed-out';
  });
  await page.goto(origin + '/admin');
  return {
    data, page, requests, writes, post: (path) => requests.filter((request) =>
      request.path === path && request.method === 'POST'),
  };
}

const button = (root, name) => root.getByRole('button', { name, exact: true });
const dialog = (page, name) => page.getByRole('dialog', { name, exact: true });
const visible = (locator) => locator.waitFor({ state: 'visible', timeout: 5000 });
const hidden = (locator) => locator.waitFor({ state: 'hidden', timeout: 5000 });
const tab = (page, name) => button(page.getByRole('navigation'), name).click();
const queue = (page) => page.locator('summary').filter({ hasText: 'Solicitações pendentes' });
const secrets = (page) => page.locator('summary').filter({ hasText: 'Gerenciar segredos da nuvem' });

async function confirm(root, page, label) {
  await button(root, label).click();
  await button(dialog(page, label), 'Confirmar').click();
}

async function assertLiteralMarkup(page, root) {
  await visible(root.getByText(hostile, { exact: true }).first());
  assert.equal(await root.locator('img, script').count(), 0);
  assert.equal(await page.evaluate(() => window.ownerMarkup), undefined);
}

test('clientes loads a signup queue on demand and refreshes it after approval', async (t) => {
  const f = await fixture(t);
  const { page, data, writes } = f;
  writes.set(signupPath, (body) => {
    assert.deepEqual(body, {});
    data.customers.items[0].status = 'active';
    data.requests.requests.shift();
  });
  await tab(page, 'Clientes');
  await visible(queue(page));
  assert.ok(!f.requests.some(({ path }) => path === 'requests'));
  await queue(page).click();
  await visible(page.getByRole('heading', { name: 'Cadastros pendentes' }));
  await assertLiteralMarkup(page, page.locator('#content'));
  await button(page, 'Aprovar cadastro').click();
  const approval = dialog(page, 'Aprovar cadastro');
  await visible(approval.getByText('Aprovar o cadastro de ' + hostile + '?'));
  assert.equal(await approval.locator('img, script').count(), 0);
  await button(approval, 'Confirmar').click();
  await visible(page.getByText('Cadastro aprovado.'));
  await hidden(page.getByRole('heading', { name: 'Cadastros pendentes' }));
  await visible(page.getByRole('heading', { name: 'Pedidos de tamanho' }));
  assert.equal(f.post(signupPath).length, 1);
  assert.ok(f.requests.filter(({ path }) => path === 'requests').length >= 2);
});

test('owner can approve and decline size requests, including a long-running response', async (t) => {
  const { page, data, writes, post } = await fixture(t);
  writes.set('projects/large/approve-size', (body) => {
    assert.deepEqual(body, {});
    data.requests.requests = data.requests.requests.filter(({ projectId }) => projectId !== 'large');
    data['operations/size'] = { state: 'done' };
    return { state: 'working', poll: '/admin/api/operations/size' };
  });
  writes.set('projects/extra/decline-size', (body) => {
    assert.deepEqual(body, {});
    data.requests.requests = data.requests.requests.filter(({ projectId }) => projectId !== 'extra');
    return { state: 'declined' };
  });
  await tab(page, 'Clientes');
  await queue(page).click();
  const large = page.getByRole('listitem').filter({ hasText: 'Projeto grande' });
  await visible(large.getByText(/8 vCPU.*16 GiB de RAM.*80 GiB de disco/));
  await confirm(large, page, 'Aprovar tamanho');
  await visible(page.getByText('Tamanho aprovado.'));
  await hidden(large);
  await confirm(page.getByRole('listitem').filter({ hasText: 'Projeto extra' }), page, 'Recusar tamanho');
  await visible(page.getByText('Pedido de tamanho recusado.'));
  await hidden(page.getByRole('heading', { name: 'Pedidos de tamanho' }));
  assert.equal(post('projects/large/approve-size').length, 1);
  assert.equal(post('projects/extra/decline-size').length, 1);
  assert.equal(await page.getByText('Tipo ignorado').count(), 0);
});

test('owner can approve and decline removal requests with distinct project and service targets', async (t) => {
  const { page, data, writes, post } = await fixture(t);
  for (const [id, action] of [['service-removal', 'approve'], ['full-removal', 'decline']]) {
    writes.set('removals/' + id + '/' + action, (body) => {
      assert.deepEqual(body, {});
      data.removals.removals = data.removals.removals.filter((item) => item.id !== id);
    });
  }
  await tab(page, 'Clientes');
  await queue(page).click();
  const service = page.getByRole('listitem').filter({ hasText: 'Volume de dados' });
  await button(service, 'Aprovar remoção').click();
  const approval = dialog(page, 'Aprovar remoção');
  await visible(approval.getByText(/Projeto principal apaga os recursos selecionados/));
  assert.equal(await approval.locator('img, script').count(), 0);
  await button(approval, 'Cancelar').click();
  assert.equal(post('removals/service-removal/approve').length, 0);
  await confirm(service, page, 'Aprovar remoção');
  await visible(page.getByText('Remoção aprovada.'));
  await hidden(service);
  await confirm(page.getByRole('listitem').filter({ hasText: 'Outro projeto (projeto inteiro)' }), page, 'Recusar remoção');
  await visible(page.getByText('Pedido de remoção recusado.'));
  await hidden(page.getByRole('heading', { name: 'Pedidos de remoção' }));
  assert.equal(post('removals/service-removal/approve').length, 1);
  assert.equal(post('removals/full-removal/decline').length, 1);
});

test('customer panel scopes pending requests and confirms project removal and account closure', async (t) => {
  const { page, data, writes, post } = await fixture(t);
  writes.set(projectPath, (body, key) => {
    assert.deepEqual(body, { idempotencyKey: key });
    data['customers/account'].projects = [];
  });
  writes.set('customers/account/close', (body) => {
    assert.deepEqual(body, {});
    data.customers.items.pop();
  });
  await tab(page, 'Clientes');
  const account = page.getByRole('row').filter({ hasText: 'Conta de teste' });
  await button(account, 'Ver cliente').click();
  const panel = page.getByRole('complementary', { name: 'Cliente · Conta de teste' });
  await visible(panel.getByText('Projeto principal', { exact: true }));
  await visible(panel.getByText('Projeto grande · Conta de teste'));
  await visible(panel.getByText(/Volume de dados/));
  assert.equal(await panel.getByText(/Outro projeto/).count(), 0);
  assert.equal(await panel.getByRole('heading', { name: 'Cadastros pendentes' }).count(), 0);

  for (const [action, path] of [['Remover projeto', projectPath], ['Encerrar conta', 'customers/account/close']]) {
    if (action === 'Encerrar conta') {
      await button(account, 'Ver cliente').click();
      await visible(panel.getByText('Nenhum projeto listado.'));
    }
    await button(panel, action).click();
    const confirmation = dialog(page, action);
    await visible(confirmation.getByText(/permanentemente/));
    await button(confirmation, 'Cancelar').click();
    assert.equal(post(path).length, 0);
    await confirm(panel, page, action);
    await visible(page.getByText(action === 'Remover projeto' ? 'Projeto removido.' : 'Conta encerrada.'));
    assert.equal(post(path).length, 1);
  }
  await hidden(account);
});

test('invite revocation requires confirmation and refreshes a pending row even without a copy link', async (t) => {
  const { page, data, writes, post } = await fixture(t);
  for (const id of ['pending', 'no-link']) {
    writes.set('invites/' + id + '/revoke', (body) => {
      assert.deepEqual(body, {});
      data.invites.items.find((item) => item.id === id).status = 'revoked';
    });
  }
  await tab(page, 'Convites');
  const pending = page.getByRole('row').filter({ hasText: hostile });
  const noLink = page.getByRole('row').filter({ hasText: 'Convite sem link' });
  const used = page.getByRole('row').filter({ hasText: 'Convite utilizado' });
  await visible(button(pending, 'Copiar link'));
  await visible(button(noLink, 'Revogar'));
  assert.equal(await button(noLink, 'Copiar link').count(), 0);
  assert.equal(await button(used, 'Revogar').count(), 0);
  await button(pending, 'Revogar').click();
  const revoke = dialog(page, 'Revogar convite');
  await visible(revoke.getByText('Revogar o convite de ' + hostile + '? O link deixará de funcionar.'));
  assert.equal(await revoke.locator('img, script').count(), 0);
  await button(revoke, 'Cancelar').click();
  assert.equal(post('invites/pending/revoke').length, 0);
  for (const [row, id] of [[pending, 'pending'], [noLink, 'no-link']]) {
    await button(row, 'Revogar').click();
    await button(revoke, 'Confirmar').click();
    await visible(row.getByText('Revogado', { exact: true }));
    assert.equal(await button(row, 'Revogar').count(), 0);
    assert.deepEqual(post('invites/' + id + '/revoke').map(({ body }) => body), [{}]);
  }
});

test('project limit saves a positive integer or null and rejects invalid input', async (t) => {
  const { page, data, writes, post } = await fixture(t);
  writes.set('settings', (body) => { data.settings.projectLimit = body.projectLimit; });
  await tab(page, 'Configurações');
  await button(page, 'Editar limite').click();
  const edit = dialog(page, 'Editar limite de projetos');
  const limit = edit.getByLabel('Projetos por conta');
  assert.equal(await limit.inputValue(), '5');
  for (const invalid of ['1.5', '1e3', '-1', '0', '9007199254740992']) {
    await limit.fill(invalid);
    await button(edit, 'Salvar').click();
    await visible(edit.getByText('Informe um número inteiro positivo.'));
  }
  assert.equal(post('settings').length, 0);
  await limit.fill('12');
  await button(edit, 'Salvar').click();
  await visible(page.getByText('12', { exact: true }));
  await button(page, 'Editar limite').click();
  assert.equal(await limit.inputValue(), '12');
  await limit.fill('');
  await button(edit, 'Salvar').click();
  await visible(page.getByText('Sem limite'));
  assert.deepEqual(post('settings').map(({ body }) => body), [{ projectLimit: 12 }, { projectLimit: null }]);
});

test('cloud secrets are write-only and a saved token can be applied with a tunnel restart', async (t) => {
  const { page, data, writes, post } = await fixture(t);
  const submitted = 'synthetic-input-value';
  const stored = 'synthetic-stored-value';
  Object.assign(data.secrets.secrets[0], { value: stored, setBy: stored, help: stored });
  writes.set('secrets/tunnel_token', (body, key) => {
    assert.deepEqual(body, { value: submitted, idempotencyKey: key });
    if (post('secrets/tunnel_token').length === 1) {
      return { status: 503, error: { message: submitted + hostile } };
    }
    Object.assign(data.secrets.secrets[0], { needed: false, set: true, pendingRestart: true });
    return { ...ack, value: submitted, says: submitted };
  });
  writes.set('secrets/tunnel_token/restart', (body) => {
    assert.deepEqual(body, {});
    data.secrets.secrets[0].pendingRestart = false;
  });
  await tab(page, 'Configurações');
  await secrets(page).click();
  await assertLiteralMarkup(page, page.locator('#content'));
  const token = page.getByRole('listitem').filter({ hasText: 'Token do túnel' });
  await visible(token.getByText('Configuração necessária'));
  await button(token, 'Definir segredo').click();
  const set = dialog(page, 'Definir segredo');
  const value = set.getByLabel('Novo valor');
  assert.equal(await value.getAttribute('type'), 'password');
  assert.equal(await value.inputValue(), '');
  await value.fill(submitted);
  await button(set, 'Salvar segredo').click();
  await visible(set.getByText('Não foi possível concluir a ação. Tente novamente.'));
  assert.ok(!(await set.textContent()).includes(submitted));
  await button(set, 'Salvar segredo').click();
  await visible(token.getByText('Reinício pendente'));
  await hidden(set);
  assert.equal(await page.locator('input[type=password]').count(), 0);
  assert.equal(post('secrets/tunnel_token')[0].key, post('secrets/tunnel_token')[1].key);

  await button(token, 'Substituir segredo').click();
  assert.equal(await value.inputValue(), '');
  await button(set, 'Cancelar').click();
  await button(token, 'Reiniciar túnel').click();
  await visible(dialog(page, 'Reiniciar túnel').getByText(/aplicar o novo segredo/));
  await button(dialog(page, 'Reiniciar túnel'), 'Cancelar').click();
  assert.equal(post('secrets/tunnel_token/restart').length, 0);
  await confirm(token, page, 'Reiniciar túnel');
  await visible(token.getByText('Configurado', { exact: true }));
  assert.equal(await button(token, 'Reiniciar túnel').count(), 0);
  assert.deepEqual(post('secrets/tunnel_token/restart').map(({ body }) => body), [{}]);
  assert.equal(await page.getByText(stored).count(), 0);
  assert.equal(await page.getByText(submitted).count(), 0);
  assert.equal(await page.evaluate(() => document.body.textContent.includes('synthetic-')), false);
});

test('missing and empty optional endpoints leave the customer and settings views usable', async (t) => {
  const { page, data } = await fixture(t);
  delete data.requests;
  delete data.secrets;
  data.removals = { items: [] };
  data.customers.items.shift();
  await tab(page, 'Clientes');
  await queue(page).click();
  await visible(page.getByText('Nenhuma solicitação pendente.', { exact: true }));
  await visible(button(page, 'Histórico'));
  assert.equal(await page.getByRole('heading', { name: 'Pedidos de remoção' }).count(), 0);
  delete data.removals;
  data.requests = { items: [] };
  await Promise.all([
    page.waitForResponse((response) => response.url().endsWith('/admin/api/removals') && response.status() === 404),
    button(page, 'Atualizar').click(),
  ]);
  await visible(page.getByText('Nenhuma solicitação pendente.', { exact: true }));
  await tab(page, 'Configurações');
  await secrets(page).click();
  await visible(page.getByText('Nenhum segredo da nuvem disponível.'));
  await visible(page.getByRole('table', { name: 'Presença de segredos' }).getByText('Configurado'));
  await visible(button(page, 'Rotacionar chaves'));
});

for (const session of ['owner', 'non-owner']) {
  test('sign-out clears the workspace and offers a fresh sign-in for ' + session, async (t) => {
    const { page, post, requests } = await fixture(t, session);
    if (session === 'owner') {
      await tab(page, 'Clientes');
      await button(page.getByRole('row').filter({ hasText: 'Conta de teste' }), 'Ver cliente').click();
      await visible(page.getByRole('complementary'));
    } else {
      await visible(page.getByRole('heading', { name: 'Acesso restrito' }));
      await visible(button(page.locator('#content'), 'Sair'));
      assert.deepEqual(requests.map(({ path }) => path), ['session']);
    }
    await button(page, 'Sair').click();
    const link = page.getByRole('link', { name: 'Entrar com Automagik ID' });
    await link.and(page.locator('[href="' + signIn + '"]')).waitFor({ timeout: 5000 });
    assert.deepEqual(post('signout').map(({ body }) => body), [{}]);
    assert.equal(await button(page, 'Sair').count(), 0);
    assert.equal(await page.getByRole('navigation').count(), 0);
    assert.equal(await page.getByRole('complementary').count(), 0);
    assert.equal(await page.locator('#details').textContent(), '');
  });
}

test('a rejected sign-out retains the session and allows a retry with the same key', async (t) => {
  const { page, post, writes } = await fixture(t, 'non-owner');
  const signOut = writes.get('signout');
  writes.set('signout', (body) => post('signout').length === 1 ? { status: 403, error: { message: hostile } } : signOut(body));
  await visible(page.getByRole('heading', { name: 'Acesso restrito' }));
  await button(page, 'Sair').click();
  await visible(page.getByText('Não foi possível sair. Tente novamente.'));
  assert.equal(await page.getByRole('link', { name: 'Entrar com Automagik ID' }).count(), 0);
  await button(page, 'Sair').click();
  await visible(page.getByRole('link', { name: 'Entrar com Automagik ID' }));
  assert.equal(post('signout').length, 2);
  assert.equal(post('signout')[0].key, post('signout')[1].key);
});

test('a passkey approval displays the signed statement as text and waits for completion', async (t) => {
  const { page, data, writes, post } = await fixture(t);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true,
  } });
  const credentialId = await page.evaluate(async () => {
    const credential = await navigator.credentials.create({ publicKey: {
      rp: { id: 'localhost', name: 'Arca' },
      user: { id: new Uint8Array([1]), name: 'owner', displayName: 'Owner' },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    } });
    return credential.id;
  });
  const challenge = Buffer.alloc(32, 7).toString('base64url');
  writes.set(signupPath, () => ({
    approvalId: 'signup-approval', says: hostile, statement: hostile + '\u202E',
    publicKey: { challenge, rpId: 'localhost', userVerification: 'required',
      allowCredentials: [{ type: 'public-key', id: credentialId }] },
  }));
  writes.set('approvals/signup-approval', ({ assertion }) => {
    assert.equal(assertion.id, credentialId);
    assert.ok(assertion.response.signature);
    const clientData = JSON.parse(Buffer.from(assertion.response.clientDataJSON, 'base64url'));
    assert.equal(clientData.challenge, challenge);
    assert.equal(clientData.origin, origin);
    assert.equal(clientData.type, 'webauthn.get');
    data.customers.items[0].status = 'active';
    data.requests.requests.shift();
    data['approvals/signup-approval'] = { state: 'done' };
    return { state: 'working', poll: '/admin/api/approvals/signup-approval' };
  });
  await tab(page, 'Clientes');
  await queue(page).click();
  await confirm(page, page, 'Aprovar cadastro');
  const sign = dialog(page, 'Confirmar com chave de acesso');
  await assertLiteralMarkup(page, sign);
  await visible(sign.getByText(hostile + '[U+202E]', { exact: true }));
  assert.equal(post('approvals/signup-approval').length, 0);
  assert.equal(await page.getByText('Cadastro aprovado.').count(), 0);
  await button(sign, 'Usar chave de acesso').click();
  await visible(page.getByText('Cadastro aprovado.'));
  assert.equal(post('approvals/signup-approval').length, 1);
});

test('a rejected passkey approval requests a fresh assertion and key on retry', async (t) => {
  const { page, data, writes, post } = await fixture(t);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true,
  } });
  const credentialId = await page.evaluate(async () => {
    const credential = await navigator.credentials.create({ publicKey: {
      rp: { id: 'localhost', name: 'Arca' },
      user: { id: new Uint8Array([2]), name: 'owner', displayName: 'Owner' },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    } });
    return credential.id;
  });
  const challenge = Buffer.alloc(32, 9).toString('base64url');
  writes.set(signupPath, () => ({
    approvalId: 'retry-approval', says: 'Aprovar cadastro', statement: 'Aprovar cadastro',
    publicKey: { challenge, rpId: 'localhost', userVerification: 'required',
      allowCredentials: [{ type: 'public-key', id: credentialId }] },
  }));
  writes.set('approvals/retry-approval', () => {
    if (post('approvals/retry-approval').length === 1) {
      return { status: 409, error: { code: 'Conflict', message: 'Assinatura rejeitada. Tente novamente.' } };
    }
    data.customers.items[0].status = 'active';
    data.requests.requests.shift();
    return { state: 'done' };
  });
  await tab(page, 'Clientes');
  await queue(page).click();
  await confirm(page, page, 'Aprovar cadastro');
  const sign = dialog(page, 'Confirmar com chave de acesso');
  await visible(sign);
  assert.equal(await sign.locator('p.arca-muted').count(), 1);
  await button(sign, 'Usar chave de acesso').click();
  await visible(sign.getByText('Assinatura rejeitada. Tente novamente.'));
  await button(sign, 'Usar chave de acesso').click();
  await visible(page.getByText('Cadastro aprovado.'));
  const attempts = post('approvals/retry-approval');
  assert.equal(attempts.length, 2);
  assert.notEqual(attempts[0].key, attempts[1].key);
  assert.notEqual(attempts[0].body.assertion.response.signature, attempts[1].body.assertion.response.signature);
});

test('a network failure on passkey approval reuses the signed assertion and key on retry', async (t) => {
  const { page, data, writes, post } = await fixture(t);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true,
  } });
  const credentialId = await page.evaluate(async () => {
    const credential = await navigator.credentials.create({ publicKey: {
      rp: { id: 'localhost', name: 'Arca' },
      user: { id: new Uint8Array([3]), name: 'owner', displayName: 'Owner' },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    } });
    return credential.id;
  });
  const challenge = Buffer.alloc(32, 11).toString('base64url');
  writes.set(signupPath, () => ({
    approvalId: 'net-approval', says: 'Aprovar cadastro', statement: 'Aprovar cadastro',
    publicKey: { challenge, rpId: 'localhost', userVerification: 'required',
      allowCredentials: [{ type: 'public-key', id: credentialId }] },
  }));
  writes.set('approvals/net-approval', () => {
    data.customers.items[0].status = 'active';
    data.requests.requests.shift();
    return { state: 'done' };
  });
  const seen = [];
  await page.route('**/admin/api/approvals/net-approval', async (route) => {
    const req = route.request();
    const payload = JSON.parse(req.postData());
    seen.push({ key: req.headers()['idempotency-key'], signature: payload.assertion.response.signature });
    if (seen.length === 1) {
      await route.abort('failed');
      return;
    }
    await route.fallback();
  });
  await tab(page, 'Clientes');
  await queue(page).click();
  await confirm(page, page, 'Aprovar cadastro');
  const sign = dialog(page, 'Confirmar com chave de acesso');
  await button(sign, 'Usar chave de acesso').click();
  await visible(sign.getByText('Não foi possível se conectar à API.'));
  await button(sign, 'Usar chave de acesso').click();
  await visible(page.getByText('Cadastro aprovado.'));
  assert.equal(seen.length, 2);
  assert.equal(seen[0].key, seen[1].key);
  assert.equal(seen[0].signature, seen[1].signature);
  assert.equal(post('approvals/net-approval').length, 1);
});
