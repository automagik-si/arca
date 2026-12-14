import assert from 'node:assert/strict';
import { mkdir, readFile } from 'node:fs/promises';
import { extname, join } from 'node:path';
import { after, before, test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { chromium } from 'playwright';

const origin = 'https://arca.example';
const gallery = process.env.ARCA_UI_QA_DIR;
const headers = {
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'",
  'cache-control': 'no-store', 'referrer-policy': 'no-referrer', 'x-content-type-options': 'nosniff',
};
const mime = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript',
  '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.png': 'image/png',
};
const overview = {
  tenant: 'Varejo', workspace: 'Produção', asOf: '2026-06-10T16:20:00Z',
  hourlyUsd: 1.25, projected30dUsd: 900, wasteMonthlyUsd: 68.40,
  capacity: { owned: 60, free: 20, paid: 20 },
  findings: [
    { id: 'disco', title: 'Disco parado', detail: 'Volume de testes · sem uso há 12 dias', monthlyUsd: 42, action: 'DestroyStoppedDisk' },
    { id: 'rota', title: 'Rota sem resposta', detail: 'Serviço de voz · 6 tentativas de ativação', monthlyUsd: 18, action: 'DisarmAutoWake' },
    { id: 'contrato', title: 'Locação perto do fim', detail: 'Processamento em lote · expira em 40 min', monthlyUsd: 8.40, action: 'Reconcile' },
  ],
  events: [
    { summary: 'Limite diário aprovado', occurredAt: '2026-06-10T16:12:00Z' },
    { summary: 'Disco ocioso identificado', occurredAt: '2026-06-10T15:45:00Z' },
    { summary: 'Inventário da nuvem atualizado', occurredAt: '2026-06-10T14:08:00Z' },
  ],
  providerTypes: [{ id: 'gcp', name: 'Google Cloud' }, { id: 'aws', name: 'AWS' }],
  providers: [
    ['owned', 'Metal próprio', 'Firecracker nativo · $0,00/h', 'BR', 'São Paulo', 18, 0],
    ['cloud', 'Google Cloud', 'Cloud Run CPU/GPU · mínimo zero', 'BR', 'São Paulo', 6, 250],
    ['cloud', 'AWS', 'Lambda e Fargate Spot · base ARM', 'US', 'Virgínia', 4, 190],
    ['gpu', 'Colab', 'Pool gratuito', 'US', 'Oregon', 2, 0],
    ['gpu', 'Verda', 'Volume retido', 'EU', 'Finlândia', 0, 42],
    ['gpu', 'Vast', 'GPU sob locação', 'BR', 'São Paulo', 1, 378],
    ['paas', 'Railway', 'Serviços gerenciados', 'EU', 'Amsterdã', 1, 18],
    ['paas', 'Vercel', 'Funções sob demanda', 'BR', 'São Paulo', 3, 22],
  ].map(([group, name, substrate, residency, region, workloads, monthlyUsd], i) => ({
    id: 'fonte-' + i, name, group, substrate, residency, region, workloads, monthlyUsd,
    nativeMicroVm: group === 'cloud', federated: group !== 'owned', healthy: i !== 6,
  })),
  fabric: {
    id: 'malha',
    tiers: [
      { level: -1, name: 'Pool gratuito', hourlyUsd: 0, state: 'Pronto', ready: true, streams: 3, warmSlots: 2 },
      { level: 0, name: 'GPU própria', hourlyUsd: 0, state: 'Pronto', ready: true, streams: 8, warmSlots: 4 },
      { level: 0.5, name: 'Base consolidada', hourlyUsd: 0.42, state: 'Ocioso', ready: false, streams: 0, warmSlots: 1, idle: true, deadline: '2026-06-10T16:24:30Z' },
      { level: 1, name: 'Burst pago', hourlyUsd: 0, state: 'Desligado por padrão', ready: false, streams: 0, warmSlots: 0 },
    ],
    models: [
      { name: 'voz-pt', tier: 0, healthy: true, rttMs: 18 },
      { name: 'texto-rapido', tier: -1, healthy: true, rttMs: 42 },
      { name: 'resumo-longo', tier: 0.5, healthy: false, reason: 'Sem resposta' },
    ],
    guardrails: { dailyBudgetUsd: 0, weeklyBudgetUsd: 0, idleStopS: 300, brMaxPremiumPct: 15 },
  },
  absorption: { sources: [{ id: 'fonte-1', name: 'Google Cloud · São Paulo' }], pipelines: [] },
};
const inventory = {
  id: 'inventario',
  resources: [
    { id: 'app', name: 'servico-voz', role: 'Computação', dependsOn: ['banco-compartilhado'], shared: false, canRetire: true },
    { id: 'banco', name: 'banco-compartilhado', role: 'Banco de dados', dependsOn: [], shared: true,
      canRetire: true, reason: 'A instância SQL atende dois serviços. Removê-la também interromperia os pedidos.',
      dependents: ['servico-voz', 'servico-pedidos'] },
    { id: 'rede', name: 'entrada-publica', role: 'Rede e balanceamento', dependsOn: ['servico-voz'], shared: false, canRetire: true },
    { id: 'funcao', name: 'transcricao', role: 'Serverless', dependsOn: ['servico-voz'], shared: false, canRetire: false },
  ],
};
const plan = {
  id: 'plano', inventoryId: 'inventario', source: 'Google Cloud · São Paulo',
  currentUsd: 220, targetUsd: 85.50, recommendation: 'Firecracker em metal próprio · manter o banco na origem',
  billing: 'CompareOnly', quote: 'Fresh', energy: 'Unmeasured', digest: 'prova-demo',
  zeroLoss: true, rollback: true, sharedExcluded: true, signatureVerified: true,
};
const card = {
  id: 'proposta-demo', kind: 'Revisar proposta', status: 'pending', stepUpRequired: true,
  summary: 'Confira o impacto antes de aprovar.', approvalUrl: '/ap/proposta-demo',
  changes: [{ label: 'Disco de testes', before: 'Parado', after: 'Removido' }],
};
let browser;
before(async () => {
  browser = await chromium.launch();
  if (gallery) await mkdir(gallery, { recursive: true });
});
after(async () => { await browser?.close(); });

async function fixture(t, options = {}) {
  const context = await browser.newContext({ ...options, locale: 'pt-BR', timezoneId: 'America/Sao_Paulo' });
  await context.addCookies([{ url: origin, name: 'session', value: 'demo' }]);
  const page = await context.newPage();
  page.setDefaultTimeout(6000);
  await page.clock.setFixedTime(new Date(overview.asOf));
  const state = structuredClone({ overview, inventory, plan, card });
  const errors = [];
  const posts = [];
  const assets = new Set();
  page.on('pageerror', e => errors.push(e.message));
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
  await context.route('**/*', async route => {
    try {
      const request = route.request();
      const url = new URL(request.url());
      assert.equal(url.origin, origin);
      assert.equal(url.search, '');
      const h = await request.allHeaders();
      assert.equal(h.referer, undefined);
      const path = url.pathname;
      if (path.startsWith('/v1/resources/')) {
        assert.equal(h.cookie, 'session=demo');
        const api = path.slice('/v1/resources/'.length);
        let json = state.overview;
        if (api === 'overview') assert.equal(request.method(), 'GET');
        else {
          assert.equal(request.method(), 'POST');
          assert.equal(h['content-type'], 'application/json');
          assert.match(h['idempotency-key'], /^[a-f0-9-]{36}$/);
          const body = request.postDataJSON();
          posts.push({ api, body });
          if (api === 'absorb/discover') json = state.inventory;
          else if (api === 'absorb/plan') json = { retireIds: body.retireIds, ...state.plan };
          else {
            assert.ok(['actions/propose', 'fabric/guardrails', 'providers/connect'].includes(api));
            json = state.card;
          }
        }
        return await route.fulfill({ json, headers });
      }
      const file = path === '/resources' ? 'resources/index.html' : path.slice(1);
      assert.match(file, /^(resources\/(index\.html|app\.(css|js))|shared\/[\w./-]+)$/);
      assets.add(file);
      await route.fulfill({ headers, contentType: mime[extname(file)], body: await readFile(new URL('../dist/' + file, import.meta.url)) });
    } catch (error) {
      errors.push(error.message);
      await route.abort().catch(() => {});
    }
  });
  t.after(async () => {
    await context.close();
    assert.deepEqual(errors, []);
  });
  const open = async (hash = '') => {
    const response = await page.goto(origin + '/resources' + hash);
    for (const [name, value] of Object.entries(headers)) assert.equal(response.headers()[name], value);
    await page.getByRole('tabpanel').waitFor();
    await page.evaluate(() => document.fonts.ready);
  };
  return { page, state, open, posts, assets };
}

const button = (page, name) => page.getByRole('button', { name, exact: true });
const visible = (page, text) => page.getByText(text, { exact: true }).first().waitFor();
async function view(page, id) {
  await page.locator('#tab-' + id).click();
  await page.locator('#view-' + id).waitFor();
  assert.equal(new URL(page.url()).hash, '#' + id);
}
async function inspect(page, screenshot) {
  assert.equal(await page.locator('[style],[onclick],[onerror],script:not([src]),style').count(), 0);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth &&
    [...document.querySelectorAll('dialog[open]')].every(d => d.scrollWidth <= d.clientWidth)));
  if (gallery && screenshot) {
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({ path: join(gallery, screenshot + '.png'), fullPage: true, caret: 'initial' });
  }
}
async function verifyProposal(page) {
  const link = page.getByRole('link', { name: 'Revisar com Passkey →' });
  await link.waitFor();
  assert.equal(await link.getAttribute('href'), origin + card.approvalUrl);
  assert.match(await page.locator('#diff').innerText(), /Parado → Removido/);
  await inspect(page);
  await button(page, 'Fechar').click();
}

async function verifyChecklist(page) {
  await page.evaluate(() => document.fonts.ready);
  const statuses = page.getByText(/^(Confirmado|Pendente)$/);
  assert.equal(await statuses.count(), 4);
  for (const status of await statuses.all()) {
    const layout = await status.evaluate(pill => {
      const row = pill.parentElement;
      const range = document.createRange();
      range.selectNodeContents(row.firstChild);
      const label = range.getBoundingClientRect();
      range.selectNodeContents(pill);
      const badge = pill.getBoundingClientRect();
      return {
        lines: range.getClientRects().length,
        beside: label.right <= badge.left && label.top < badge.bottom && badge.top < label.bottom,
        aligned: Math.abs(badge.right - row.getBoundingClientRect().right) < 1,
        fits: pill.scrollWidth <= pill.clientWidth && row.scrollWidth <= row.clientWidth,
      };
    });
    assert.deepEqual(layout, { lines: 1, beside: true, aligned: true, fits: true });
  }
}

test('approvalHref requires a non-empty array of changes', async () => {
  const trusted = await readFile(new URL('../src/trusted-url.js', import.meta.url), 'utf8');
  const model = await readFile(new URL('../src/resources/model.js', import.meta.url), 'utf8');
  const approvalHref = runInNewContext(trusted + '\n' + model + '\napprovalHref', { URL, location: new URL(origin) });
  for (const changes of ['abc', { length: 1 }, []]) {
    assert.equal(approvalHref({ ...card, changes }), null);
  }
  assert.equal(approvalHref(card), origin + card.approvalUrl);
});

test('plan requests preserve disabled buttons on failure and success', async t => {
  const { page, open, state } = await fixture(t);
  await open('#absorb');
  await button(page, 'Descobrir recursos').click();
  const changeSource = await button(page, 'Trocar origem').elementHandle();
  await changeSource.evaluate(node => { node.disabled = true; });
  const create = button(page, 'Criar plano e prova →');
  state.plan.retireIds = ['banco'];
  await create.click();
  await page.getByRole('alert').waitFor();
  assert.ok(await changeSource.isDisabled());
  assert.ok(await create.isEnabled());
  delete state.plan.retireIds;
  await create.click();
  await visible(page, 'Prova de eficiência');
  // The successful response replaces the stage. Check the original button.
  assert.ok(await changeSource.evaluate(node => node.disabled));
});

for (const [reason, blocked] of [
  ['an incomplete safety check', { sharedExcluded: false }],
  ['a stale quote', { quote: 'StaleQuote' }],
]) {
  test('re-enabling the cutover button cannot bypass ' + reason, async t => {
    const { page, open, state, posts } = await fixture(t);
    Object.assign(state.plan, blocked);
    await open('#absorb');
    await button(page, 'Descobrir recursos').click();
    await button(page, 'Criar plano e prova →').click();
    await button(page, 'Verificar corte →').click();
    const cut = button(page, 'Propor corte com Passkey');
    assert.ok(await cut.isDisabled());
    await cut.evaluate(node => { node.disabled = false; });
    await cut.click();
    assert.equal(await page.getByRole('dialog').count(), 0);
    assert.deepEqual(posts.map(post => post.api), ['absorb/discover', 'absorb/plan']);
  });
}

test('mobile cutover keeps confirmed and pending pills beside their labels', async t => {
  const { page, open, state } = await fixture(t, { viewport: { width: 390, height: 844 } });
  state.plan.sharedExcluded = false;
  await open('#absorb');
  await button(page, 'Descobrir recursos').click();
  await button(page, 'Criar plano e prova →').click();
  await button(page, 'Verificar corte →').click();
  await visible(page, 'Pendente');
  await verifyChecklist(page);
  await inspect(page);
});

for (const [size, viewport] of [['desktop', { width: 1440, height: 900 }], ['mobile', { width: 390, height: 844 }]]) {
  for (const colorScheme of ['light', 'dark']) {
    const prefix = size + '-' + colorScheme + '-';
    test(prefix + 'resources under strict CSP', async t => {
      const { page, open, posts, assets } = await fixture(t, { viewport, colorScheme });
      await open();
      assert.equal(await page.locator('html').getAttribute('data-theme'), colorScheme);
      for (const file of ['tokens.css', 'arca-ds.css', 'fonts/fredoka-latin.woff2', 'fonts/dm-sans-latin.woff2',
        'arca-ark/arca-ark-horizontal.svg']) assert.ok(assets.has('shared/' + file), file);
      for (const text of ['$1,25/h', '$900,00 em 30 dias', '80%', '7 de 8', '$68,40']) await visible(page, text);
      assert.equal(await page.getByRole('progressbar').count(), 3);
      await inspect(page, prefix + 'overview');
      await button(page, 'Propor ação (Passkey)').first().click();
      await verifyProposal(page);
      assert.deepEqual(posts.pop(), { api: 'actions/propose', body: { kind: 'DestroyStoppedDisk', targetId: 'disco' } });

      await view(page, 'providers');
      await inspect(page, prefix + 'providers');
      await button(page, 'Nuvem elástica').click();
      assert.equal(await page.locator('.provider').count(), 2);
      assert.equal(await page.getByText('MicroVM nativa · zero KVM aninhado').count(), 2);
      await button(page, '+ Conectar provedor').click();
      await page.getByLabel('Tipo de provedor').selectOption('aws');
      await page.getByLabel('Região').fill('sa-east-1');
      await page.getByLabel('Emissor OIDC').fill('https://emissor.example');
      const role = page.getByLabel('Função federada (WIF)');
      for (const invalid of ['AKIA...DEMO', '{"private_key":"demo"}']) {
        await role.fill(invalid);
        await button(page, 'Propor conexão com Passkey').click();
        await page.getByText(/Chaves estáticas são proibidas/).waitFor();
        assert.equal(posts.length, 0);
        await inspect(page);
      }
      await role.fill('operador');
      await button(page, 'Propor conexão com Passkey').click();
      await verifyProposal(page);
      assert.deepEqual(posts.pop(), { api: 'providers/connect', body: {
        kind: 'ProviderConnect', type: 'aws', region: 'sa-east-1', residency: 'BR', issuer: 'https://emissor.example', role: 'operador',
      } });

      await view(page, 'fabric');
      await inspect(page, prefix + 'fabric');
      assert.equal(await page.locator('.tier').count(), 4);
      await visible(page, '00:04:30');
      const live = page.locator('.card').filter({ hasText: '/v1/models' });
      assert.match(await live.innerText(), /voz-pt/);
      assert.doesNotMatch(await live.innerText(), /resumo-longo/);
      assert.match(await page.locator('.card').filter({ hasText: 'Rotas em quarentena' }).innerText(), /resumo-longo/);
      await page.getByLabel('Orçamento diário').fill('5.50');
      await page.getByLabel('Orçamento semanal').fill('20');
      await page.getByLabel('Adicional máximo').fill('18');
      await page.getByLabel('Locação máxima').fill('21601');
      await button(page, 'Propor limites com Passkey').click();
      assert.equal(posts.length, 0);
      await page.getByLabel('Locação máxima').fill('21600');
      await button(page, 'Propor limites com Passkey').click();
      await verifyProposal(page);
      assert.deepEqual(posts.pop(), { api: 'fabric/guardrails', body: {
        dailyBudgetUsd: 5.5, weeklyBudgetUsd: 20, idleStopS: 300, stoppedDiskTtlS: 7200, leaseTtlS: 21600, brMaxPremiumPct: 18,
      } });
      await button(page, 'Cortar burst pago agora (Passkey)').click();
      await verifyProposal(page);
      assert.deepEqual(posts.pop(), { api: 'actions/propose', body: { kind: 'CutPaidBurst', targetId: 'malha' } });

      await view(page, 'absorb');
      await button(page, 'Descobrir recursos').click();
      await visible(page, 'Bloqueio de segurança');
      await visible(page, 'servico-pedidos');
      assert.deepEqual(posts.pop(), { api: 'absorb/discover', body: { source: 'fonte-1' } });
      const database = page.locator('.group').filter({ hasText: 'Banco de dados' }).getByRole('checkbox');
      assert.ok(await database.isDisabled());
      await inspect(page, prefix + 'absorb');
      await database.evaluate(input => { input.checked = true; });
      await page.getByLabel('Aposentar após corte').first().check();
      await button(page, 'Criar plano e prova →').click();
      await visible(page, 'Apenas comparação');
      await visible(page, 'Energia não medida');
      await visible(page, 'Diferença mensal estimada · −$134,50');
      assert.deepEqual(posts.pop(), { api: 'absorb/plan', body: { inventoryId: 'inventario', retireIds: ['app'] } });
      await inspect(page, prefix + 'absorb-plan');
      await button(page, 'Verificar corte →').click();
      await verifyChecklist(page);
      await inspect(page, prefix + 'absorb-cutover');
      await button(page, 'Propor corte com Passkey').click();
      await verifyProposal(page);
      assert.deepEqual(posts.pop(), { api: 'actions/propose', body: { kind: 'AbsorbCutover', targetId: 'plano' } });
    });
  }
}

test('untrusted display fields remain plain text and invalid approval destinations never become links', async t => {
  const { page, state, open } = await fixture(t, { viewport: { width: 390, height: 844 } });
  const markup = '<img src=x onerror=alert(1)><script>alert(2)</script>';
  state.overview.findings[0].title = markup;
  state.overview.providers[0].name = markup;
  state.overview.fabric.models[0].name = markup;
  state.inventory.resources[1].reason = markup;
  await open();
  await visible(page, markup);
  for (const url of ['javascript:alert(1)', 'https://fora.example/ap/proposta-demo', '/ap/errada', '/ap/../outra']) {
    state.card.approvalUrl = url;
    await button(page, 'Propor ação (Passkey)').first().click();
    await visible(page, 'Proposta inválida');
    assert.equal(await page.locator('a').count(), 0);
    await button(page, 'Fechar').click();
  }
  for (const key of ['providers', 'fabric', 'absorb']) {
    await view(page, key);
    if (key === 'absorb') await button(page, 'Descobrir recursos').click();
    await page.getByRole('tabpanel').getByText(markup).first().waitFor();
    await inspect(page);
  }
  assert.equal(await page.locator('img').count(), 0);
});

test('hash, keyboard navigation, theme and safe refusal on stale or inconsistent plans', async t => {
  const { page, open, state, posts } = await fixture(t);
  await open('#fabric');
  await page.getByRole('tab', { selected: true }).press('ArrowRight');
  await page.locator('#view-absorb').waitFor();
  await button(page, 'Tema escuro').click();
  assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');
  await button(page, 'Descobrir recursos').click();
  state.plan.retireIds = ['banco'];
  await button(page, 'Criar plano e prova →').click();
  await page.getByRole('alert').waitFor();
  delete state.plan.retireIds;
  state.plan.quote = 'StaleQuote';
  state.plan.energy = 'Measured';
  state.plan.energyErrorPct = 2.1;
  await button(page, 'Criar plano e prova →').click();
  await visible(page, 'Preço expirado');
  await visible(page, 'Energia não medida');
  await button(page, 'Verificar corte →').click();
  assert.ok(await button(page, 'Propor corte com Passkey').isDisabled());
  await button(page, 'Voltar ao plano').click();
  await button(page, 'Voltar ao inventário').click();
  state.plan.quote = 'Fresh';
  state.plan.rollback = false;
  await button(page, 'Criar plano e prova →').click();
  await button(page, 'Verificar corte →').click();
  assert.ok(await button(page, 'Propor corte com Passkey').isDisabled());
  assert.ok(posts.every(({ api }) => api.startsWith('absorb/')));
});

test('refresh keeps the selected group, guardrail draft and inventory without posting changes', async t => {
  const { page, open, state, posts } = await fixture(t);
  await open('#providers');
  await button(page, 'Malhas de GPU').click();
  await view(page, 'fabric');
  await page.getByLabel('Orçamento diário').fill('12');
  await view(page, 'absorb');
  await button(page, 'Descobrir recursos').click();
  await page.getByLabel('Aposentar após corte').first().check();
  state.overview.hourlyUsd = 2;
  await button(page, 'Atualizar dados').click();
  await view(page, 'overview');
  await visible(page, '$2,00/h');
  await view(page, 'providers');
  assert.equal(await page.locator('.provider').count(), 3);
  await button(page, 'Todos').click();
  assert.equal(await page.locator('.provider').count(), 8);
  await view(page, 'fabric');
  assert.equal(await page.getByLabel('Orçamento diário').inputValue(), '12');
  await view(page, 'absorb');
  assert.ok(await page.getByLabel('Aposentar após corte').first().isChecked());
  assert.deepEqual(posts, [{ api: 'absorb/discover', body: { source: 'fonte-1' } }]);
});
