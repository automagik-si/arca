const THEME_KEY = 'arca-theme';
const isTheme = (value) => value === 'light' || value === 'dark';

export function resolveTheme(preference, systemDark) {
  return isTheme(preference) ? preference : systemDark ? 'dark' : 'light';
}

export function installTheme(root, toggle) {
  const view = root.ownerDocument.defaultView;
  const system = view.matchMedia('(prefers-color-scheme: dark)');
  let preference;
  try {
    preference = view.localStorage.getItem(THEME_KEY);
  } catch {
    // Theme switching also works when storage is unavailable.
  }

  function apply() {
    const theme = resolveTheme(preference, system.matches);
    root.dataset.theme = theme;
    toggle?.setAttribute('aria-pressed', String(theme === 'dark'));
  }

  toggle?.addEventListener('click', () => {
    preference = root.dataset.theme === 'dark' ? 'light' : 'dark';
    apply();
    try {
      view.localStorage.setItem(THEME_KEY, preference);
    } catch {
      // Keep this selection for the current page.
    }
  });
  system.addEventListener('change', apply);
  apply();
}

const AUTOMAGIK_ID_ORIGIN = 'https://id.automagik.si';

function trustedHttpsHref(value, origin) {
  if (typeof value !== 'string' || !value.startsWith(origin + '/') ||
      /[\s\\\u0000-\u001f\u007f]/.test(value)) return null;
  try {
    const url = new URL(value);
    return url.origin === origin && !url.username && !url.password ? url.href : null;
  } catch {
    return null;
  }
}

const decimal = new Intl.NumberFormat('pt-BR', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const money = value => Number.isFinite(value) ? '$' + decimal.format(value) : '—';
const clock = date => new Date(date).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });

function approvalHref(card) {
  if (typeof card?.id !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/.test(card.id) ||
      card.status !== 'pending' || card.stepUpRequired !== true ||
      !Array.isArray(card.changes) || card.changes.length === 0) return null;
  const path = '/ap/' + card.id;
  if (card.approvalUrl !== path || location.protocol !== 'https:') return null;
  return trustedHttpsHref(location.origin + path, location.origin);
}

function federationError({ issuer, role, region }) {
  if (/AKIA|ASIA[A-Z0-9]{12,}|PRIVATE.KEY|private_key|client_secret|access_key|[{}]/i.test(issuer + ' ' + role + ' ' + region)) {
    return 'Chaves estáticas são proibidas. Use o emissor OIDC e a função federada WIF, sem segredos.';
  }
  if (!/^[a-z0-9-]+$/i.test(region)) return 'Informe a região sem espaços ou credenciais.';
  if (!/^https:\/\/[\w.-]+(?:\/[\w./-]*)?$/.test(issuer) || !URL.canParse(issuer) ||
      !/^[\w.:/@-]+$/.test(role)) return 'Informe um emissor HTTPS e uma função válida, sem credenciais.';
}

function planWarnings(plan) {
  const warnings = [];
  if (plan.billing !== 'Allocated') warnings.push('Apenas comparação');
  if (plan.quote !== 'Fresh') warnings.push('Preço expirado');
  if (plan.energy !== 'Measured' || !Number.isFinite(plan.energyErrorPct) ||
      Math.abs(plan.energyErrorPct) > 2) warnings.push('Energia não medida');
  return warnings;
}

const safetyChecks = [
  ['zeroLoss', 'Sem perda de dados'],
  ['sharedExcluded', 'Bancos compartilhados preservados'],
  ['rollback', 'Reversão automática verificada'],
  ['signatureVerified', 'Assinatura do plano verificada'],
];

async function resourceRequest(path, body, key) {
  const response = await fetch('/v1/resources/' + path, {
    method: body ? 'POST' : 'GET',
    credentials: 'same-origin', mode: 'same-origin', cache: 'no-store',
    redirect: 'error', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(15000),
    headers: body ? { 'Content-Type': 'application/json', 'Idempotency-Key': key } : {},
    body: body && JSON.stringify(body),
  });
  if (!response.ok) throw new Error('Falha ao consultar os recursos.');
  return response.json();
}

function element(tag, classes, ...children) {
  const node = document.createElement(tag);
  if (classes) node.className = classes;
  node.append(...children);
  return node;
}

const box = (classes, ...children) => element('div', classes, ...children);
const note = text => element('p', 'arca-muted', text);
const title = text => element('h2', '', text);
const label = text => element('h3', '', text);
const pill = text => element('span', 'arca-pill', text);
const byId = id => document.getElementById(id);

function button(text, click, classes = '') {
  const node = element('button', 'arca-button arca-button-small ' + classes, text);
  node.type = 'button';
  node.addEventListener('click', click);
  return node;
}

function badge(text, ready) {
  const node = pill(text);
  node.dataset.state = ready ? 'ready' : 'attention';
  return node;
}

const paths = {
  overview: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  providers: 'M6 19a5 5 0 0 1-1-9 7 7 0 0 1 14-1 5 5 0 0 1 0 10z',
  fabric: 'M5 5h14v14H5z M9 9h6v6H9z M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3',
  absorb: 'M3 8h16l-5-5m5 13H3l5 5',
  layers: 'M2 7l10-5 10 5-10 5z M2 12l10 5 10-5M2 17l10 5 10-5',
  money: 'M12 2v20M17 7c-1-4-10-4-10 1 0 5 10 3 10 8 0 5-9 5-10 1',
  pulse: 'M2 12h5l3-9 4 18 3-9h5',
  radar: 'M21 12a9 9 0 1 1-9-9m5 9a5 5 0 1 1-5-5m0 5 9-9',
  disk: 'M3 6a9 3 0 0 0 18 0 9 3 0 0 0-18 0v12a9 3 0 0 0 18 0V6M3 12a9 3 0 0 0 18 0',
  shield: 'M12 2l9 4v5q0 7-9 11-9-4-9-11V6zM12 8v4m0 4v.1',
  refresh: 'M21 10a9 9 0 1 0-1 7M21 4v6h-6',
  theme: 'M21 14A9 9 0 0 1 10 3a9 9 0 1 0 11 11z',
  time: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M12 6v6l4 2',
};

function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const path = document.createElementNS(svg.namespaceURI, 'path');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  path.setAttribute('d', paths[name]);
  svg.append(path);
  return svg;
}

function tile(name, tone = 'lilac') {
  return element('span', 'tile ' + tone, icon(name));
}

function field(name, text, choices) {
  const input = element(choices ? 'select' : 'input', 'arca-field');
  input.required = true;
  input.name = name;
  for (const [value, description] of choices ?? []) {
    const option = element('option', '', description);
    option.value = value;
    input.append(option);
  }
  return element('label', 'field', text, input);
}

function submit(text) {
  const node = element('button', 'arca-button arca-button-primary', text);
  node.type = 'submit';
  return node;
}

function propose(path, body, key = crypto.randomUUID()) {
  const tray = byId('proposal');
  const diff = byId('diff');
  const heading = title('Preparando proposta…');
  heading.id = 'proposal-title';
  diff.replaceChildren(heading);
  tray.showModal();
  // A dismissed request must never replace the next proposal.
  resourceRequest(path, body, key).then(card => {
    if (!heading.isConnected) return;
    const href = approvalHref(card);
    if (!href) {
      heading.textContent = 'Proposta inválida';
      diff.append(note('Não foi possível validar o link de aprovação. Nenhuma alteração foi aplicada.'));
      return;
    }
    heading.textContent = card.kind;
    const link = element('a', 'arca-button arca-button-primary', 'Revisar com Passkey →');
    link.href = href;
    link.rel = 'noreferrer';
    const changes = card.changes.map(change =>
      box('change', label(change.label), change.before ?? '—', ' → ', change.after ?? '—'));
    diff.append(note(card.summary), ...changes, note('A mudança só será aplicada após sua aprovação.'), link);
  }).catch(() => {
    if (!heading.isConnected) return;
    heading.textContent = 'Proposta indisponível';
    diff.append(button('Tentar novamente', () => propose(path, body, key)));
  });
}

const action = (kind, targetId) => propose('actions/propose', { kind, targetId });

function overview(data) {
  const { providers, findings, capacity, events } = data;
  const healthy = providers.filter(p => p.healthy === true).length;
  const total = capacity.owned + capacity.free + capacity.paid;
  const percent = count => total ? Math.round(count / total * 100) + '%' : '—';
  function metric(name, value, detail, symbol, tone) {
    return box('card metric', box('row', tile(symbol, tone), label(name)),
      box('value', value), note(detail));
  }
  const metrics = box('grid four',
    metric('Gasto agora', money(data.hourlyUsd) + '/h', money(data.projected30dUsd) + ' em 30 dias', 'money', 'cyan'),
    metric('Cobertura $0', percent(capacity.owned + capacity.free), 'Próprio + gratuito', 'layers', 'lilac'),
    metric('Provedores saudáveis', healthy + ' de ' + providers.length, 'Teste de conexão em até 2 s', 'pulse', 'cyan'),
    metric('Desperdício evitável', money(data.wasteMonthlyUsd), 'Por mês, no ritmo atual', 'radar', 'pink'));

  const radar = box('card', box('row between', title('Radar de zumbis e desperdício'), pill(String(findings.length))));
  const remedies = {
    DestroyStoppedDisk: ['Destruir disco parado', 'disk'],
    DisarmAutoWake: ['Desarmar auto-wake', 'time'],
    Reconcile: ['Reconciliar', 'refresh'],
  };
  if (!findings.length) radar.append(note('Nenhum desperdício identificado.'));
  for (const item of findings) {
    const remedy = Object.hasOwn(remedies, item.action) && remedies[item.action];
    const row = box('finding', tile(remedy ? remedy[1] : 'radar', 'pink'),
      box('detail', label(item.title), note(item.detail)),
      box('cost', money(item.monthlyUsd) + '/mês'));
    if (remedy) row.append(note(remedy[0]), button('Propor ação (Passkey)', () => action(item.action, item.id)));
    radar.append(row);
  }

  const mix = box('card stack', title('Distribuição por camada'));
  for (const [name, count, tone] of [
    ['Próprio · $0', capacity.owned, 'owned'], ['Gratuito · $0', capacity.free, 'free'],
    ['Pago sob demanda', capacity.paid, 'paid'],
  ]) {
    const bar = element('progress', tone);
    bar.max = total || 1;
    bar.value = count;
    bar.setAttribute('aria-label', name);
    mix.append(box('meter', box('row between', name, label(percent(count))), bar));
  }
  const audit = box('card stack', title('Atividade recente auditada'));
  for (const event of events) {
    const time = element('time', '', clock(event.occurredAt));
    time.dateTime = event.occurredAt;
    time.title = new Date(event.occurredAt).toLocaleString('pt-BR');
    audit.append(box('event', time, event.summary));
  }
  if (!events.length) audit.append(note('Ainda não há eventos.'));
  return box('stack', metrics, box('grid split', radar, box('stack', mix, audit)));
}

function connectProvider(types) {
  const dialog = byId('connect');
  const heading = title('Conectar provedor');
  heading.id = 'connect-title';
  const error = element('p', 'arca-error');
  error.setAttribute('role', 'alert');
  const form = element('form', 'stack', heading,
    note('Use uma identidade federada OIDC / WIF. Nunca cole uma chave de acesso.'),
    field('type', 'Tipo de provedor', types.map(t => [t.id, t.name])),
    field('residency', 'Residência dos dados', [['BR', 'Brasil'], ['EU', 'União Europeia'], ['US', 'Estados Unidos']]),
    field('region', 'Região'), field('issuer', 'Emissor OIDC (https://…)'), field('role', 'Função federada (WIF)'),
    error, box('row between', button('Cancelar', () => dialog.close()), submit('Propor conexão com Passkey')));
  form.autocomplete = 'off';
  form.addEventListener('submit', event => {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(form));
    error.textContent = federationError(values) || '';
    if (error.textContent) return;
    dialog.close();
    propose('providers/connect', { kind: 'ProviderConnect', ...values });
  });
  dialog.replaceChildren(form);
  dialog.showModal();
}

function providerView({ providers, providerTypes }, selected = '') {
  const grid = box('grid three');
  const filters = box('row filters');
  const connect = button('+ Conectar provedor', () => connectProvider(providerTypes), 'arca-button-primary');
  connect.disabled = !providerTypes.length;
  const groups = [
    ['', 'Todos'], ['owned', 'Silício próprio'], ['cloud', 'Nuvem elástica'],
    ['gpu', 'Malhas de GPU'], ['paas', 'PaaS'],
  ];
  function render(group) {
    for (const filter of filters.children) filter.setAttribute('aria-pressed', String(filter.value === group));
    grid.replaceChildren();
    for (const p of providers.filter(p => !group || p.group === group)) {
      const [symbol, tone] = p.group === 'owned' ? ['layers', 'lilac']
        : p.group === 'gpu' ? ['fabric', 'pink'] : ['providers', 'cyan'];
      const card = box('card provider stack',
        box('row', tile(symbol, tone), label(p.name), pill(p.residency)),
        box('description', p.substrate, note(p.region)),
        box('row', badge(p.healthy === true ? 'Saudável · até 2 s' : 'Sem resposta · 2 s', p.healthy === true),
          pill(p.federated === true ? 'OIDC / WIF · zero chaves estáticas'
            : p.group === 'owned' ? 'Identidade local' : 'Federação não verificada')),
        box('row between usage', p.workloads === 1 ? '1 carga ativa' : p.workloads + ' cargas ativas',
          label(money(p.monthlyUsd) + '/mês')),
        box('row', button('Reconciliar', () => action('Reconcile', p.id)),
          button('Desconectar', () => action('ProviderDisconnect', p.id), 'arca-button-quiet danger')));
      if (p.nativeMicroVm) card.querySelector('.description').append(note('MicroVM nativa · zero KVM aninhado'));
      grid.append(card);
    }
    if (!grid.children.length) grid.append(note('Nenhum provedor nesta categoria.'));
  }
  for (const [group, name] of groups) {
    const filter = button(name, () => render(group), 'arca-button-quiet');
    filter.value = group;
    filters.append(filter);
  }
  render(selected);
  return box('stack', box('row between', filters, connect), grid);
}

function guardrails(policy) {
  const fields = box('grid three');
  for (const [name, text, fallback, min, max, step] of [
    ['dailyBudgetUsd', 'Orçamento diário (USD)', 0, 0, null, 0.01],
    ['weeklyBudgetUsd', 'Orçamento semanal (USD)', 0, 0, null, 0.01],
    ['brMaxPremiumPct', 'Adicional máximo BR-First (%)', 15, 0, 100],
    ['idleStopS', 'Parada por ociosidade (s)', 300, 1],
    ['stoppedDiskTtlS', 'Destruir disco parado após (s)', 7200, 1],
    ['leaseTtlS', 'Locação máxima (s, até 6 h)', 21600, 1, 21600],
  ]) {
    const control = field(name, text);
    const input = control.querySelector('input');
    input.type = 'number';
    input.min = min;
    if (max) input.max = max;
    input.step = step ?? 1;
    input.value = policy[name] ?? fallback;
    fields.append(control);
  }
  const form = element('form', 'card stack', title('Orçamento e travas anti-zumbi'),
    note('Com limite diário ou semanal em $0,00, o burst pago fica bloqueado.'), fields,
    box('change', label('Filtro pré-boot de host'),
      'Disco ≤ $0,05/h · Download ≤ $0,005/GB · Banda ≥ 500 Mbps · Confiabilidade ≥ 98%',
      note('A prioridade para o Brasil nunca relaxa estes limites.')),
    submit('Propor limites com Passkey'));
  form.addEventListener('input', () => { form.dataset.edited = 'true'; });
  form.addEventListener('submit', event => {
    event.preventDefault();
    const values = {};
    for (const input of fields.querySelectorAll('input')) values[input.name] = input.valueAsNumber;
    propose('fabric/guardrails', values);
  });
  return form;
}

function tick() {
  for (const timer of document.querySelectorAll('time[data-countdown]')) {
    const seconds = Math.max(0, Math.ceil((Date.parse(timer.dateTime) - Date.now()) / 1000));
    timer.textContent = seconds ? new Date(seconds * 1000).toISOString().slice(11, 19) : 'Prazo atingido';
  }
}

function fabricView({ fabric }) {
  const ladder = box('grid four');
  for (const tier of fabric.tiers) {
    const card = box('card tier stack',
      box('row between', label('Tier ' + tier.level), box('cost', money(tier.hourlyUsd) + '/h')),
      title(tier.name), badge(tier.state, tier.ready === true),
      note((tier.streams === 1 ? '1 transmissão' : tier.streams + ' transmissões') + ' · ' +
        (tier.warmSlots === 1 ? '1 vaga pronta' : tier.warmSlots + ' vagas prontas')));
    if (tier.deadline) {
      const timer = element('time');
      timer.dateTime = tier.deadline;
      timer.dataset.countdown = '';
      card.append(box('row', tier.idle ? 'Parada em' : 'Locação termina em', timer));
    }
    ladder.append(card);
  }
  if (!ladder.children.length) ladder.append(note('Nenhuma camada configurada.'));
  function routes(live) {
    const card = box('card', title(live ? 'Roteamento vivo · /v1/models' : 'Rotas em quarentena'),
      note(live ? 'Teste sintético a cada 60 s' : 'Fora do catálogo até a recuperação.'));
    for (const model of fabric.models.filter(m => (m.healthy === true) === live)) {
      card.append(box('row route', label(model.name), 'Tier ' + model.tier,
        badge(live ? 'Ativa · ' + model.rttMs + ' ms' : model.reason, live)));
    }
    if (card.childElementCount === 2) card.append(note(live ? 'Nenhuma rota saudável.' : 'Nenhuma rota isolada.'));
    return card;
  }
  return box('stack',
    box('row between', title('Camadas da malha de GPU'),
      button('Cortar burst pago agora (Passkey)', () => action('CutPaidBurst', fabric.id), 'danger')),
    ladder, box('grid split', routes(true), routes(false)), guardrails(fabric.guardrails));
}

function absorption({ absorption }) {
  const { sources, pipelines } = absorption;
  const steps = element('ol', 'steps', ...['Inventário', 'Plano e prova', 'Aprovação Passkey']
    .map(text => element('li', '', text)));
  const stage = box('stack');
  const error = element('p', 'arca-error');
  error.setAttribute('role', 'alert');
  const source = field('source', 'Origem', sources.map(s => [s.id, s.name]));
  const discover = button('Descobrir recursos', () => {
    request('discover', { source: source.querySelector('select').value }, inventory);
  }, 'arca-button-primary');
  discover.disabled = !sources.length;
  const start = box('card row source', source, discover);
  const progress = box('stack');
  for (const pipeline of pipelines) progress.append(box('row', label(pipeline.name), pill(pipeline.status)));

  function show(index, ...nodes) {
    for (const [i, step] of Array.from(steps.children).entries()) {
      if (index === i) step.setAttribute('aria-current', 'step');
      else step.removeAttribute('aria-current');
    }
    stage.replaceChildren(...nodes);
    error.textContent = '';
  }

  async function request(path, body, render) {
    const controls = [...stage.querySelectorAll('button:not(:disabled),select:not(:disabled),input:not(:disabled)')];
    for (const control of controls) control.disabled = true;
    stage.setAttribute('aria-busy', 'true');
    error.textContent = '';
    try {
      render(await resourceRequest('absorb/' + path, body, crypto.randomUUID()));
      if (!stage.closest('[hidden]')) {
        steps.scrollIntoView({ block: 'nearest' });
        stage.focus({ preventScroll: true });
      }
    } catch {
      error.textContent = 'Não foi possível verificar os dados. Tente novamente.';
    } finally {
      stage.removeAttribute('aria-busy');
      for (const control of controls) control.disabled = false;
    }
  }

  function initial() {
    stage.dataset.initial = 'true';
    show(0, title('Inventário e dependências'), sources.length ? start : note('Conecte um provedor para começar.'), progress);
  }

  function inventory(data) {
    const groups = new Map();
    const shields = box('stack');
    const allowed = new Map();
    for (const item of data.resources) {
      if (!groups.has(item.role)) groups.set(item.role, box('group', label(item.role)));
      const check = element('input');
      check.type = 'checkbox';
      check.disabled = item.shared !== false || item.canRetire !== true;
      if (!check.disabled) allowed.set(item.id, check);
      const detail = box('detail', item.name);
      if (item.dependsOn.length) detail.append(note('Depende de ' + item.dependsOn.join(', ')));
      const row = box('row between resource', detail,
        element('label', 'row retire', check, check.disabled ? 'Preservar' : 'Aposentar após corte'));
      groups.get(item.role).append(row);
      if (item.shared) {
        shields.append(box('card stack shield', box('row', tile('shield', 'pink'), title('Bloqueio de segurança')),
          label(item.name), item.reason, note('Serviços dependentes'),
          element('ul', '', ...item.dependents.map(name => element('li', '', name))),
          label('Migração lado a lado'), 'A origem continua ativa. Este recurso fica fora da desativação.'));
      }
    }
    const list = box('card stack', title('Inventário e dependências'), ...groups.values());
    const plan = button('Criar plano e prova →', () => {
      const retireIds = [...allowed].filter(([, check]) => check.checked).map(([id]) => id);
      request('plan', { inventoryId: data.id, retireIds }, result => {
        if (result.inventoryId !== data.id || result.retireIds.length !== retireIds.length ||
            !retireIds.every(id => result.retireIds.includes(id))) throw new Error('Plano divergente');
        comparison(result, showInventory);
      });
    }, 'arca-button-primary');
    plan.disabled = !groups.size;
    if (!groups.size) list.append(note('Nenhum recurso encontrado.'));
    const showInventory = () => show(0,
      box('row between', label(source.querySelector('option:checked').textContent), button('Trocar origem', initial)),
      shields.children.length ? box('grid split inventory', list, shields) : list, plan);
    stage.dataset.initial = 'false';
    showInventory();
  }

  function comparison(plan, back) {
    const warnings = planWarnings(plan);
    const price = (text, value, detail) => box('card stack', label(text), box('value', money(value) + '/mês'), note(detail));
    const delta = Number.isFinite(plan.currentUsd) && Number.isFinite(plan.targetUsd)
      ? Math.round(plan.targetUsd * 100) - Math.round(plan.currentUsd * 100) : null;
    const difference = delta === null ? 'Indisponível' : (delta < 0 ? '−' : '+') + money(Math.abs(delta) / 100);
    const proof = box('card stack', title('Prova de eficiência'),
      box('row', ...warnings.map(w => badge(w, false))),
      label('Diferença mensal estimada · ' + difference),
      note('Destino menos origem. O valor não representa economia realizada.'),
      note(plan.signatureVerified === true ? 'Assinatura verificada · ' + plan.digest : 'Assinatura não verificada'));
    const next = button('Verificar corte →', () => preflight(plan, showPlan), 'arca-button-primary');
    const showPlan = () => show(1, box('grid two',
      price('Atual na nuvem', plan.currentUsd, plan.source),
      price('Destino na Arca', plan.targetUsd, plan.recommendation)), proof,
    box('row between', button('Voltar ao inventário', back), next));
    showPlan();
  }

  function preflight(plan, back) {
    const checklist = box('card stack', title('Corte seguro'), note(plan.recommendation));
    let blocked = false;
    for (const [key, name] of safetyChecks) {
      const ready = plan[key] === true;
      if (!ready) blocked = true;
      checklist.append(box('row safety-check', element('span', 'check-label', name),
        badge(ready ? 'Confirmado' : 'Pendente', ready)));
    }
    if (plan.quote !== 'Fresh') {
      blocked = true;
      checklist.append(note('Preço expirado. Gere um novo plano para continuar.'));
    }
    if (blocked) checklist.append(note('O corte fica bloqueado até a conclusão das verificações.'));
    const cut = button('Propor corte com Passkey', () => {
      if (blocked) return;
      action('AbsorbCutover', plan.id);
    }, 'arca-button-primary');
    cut.disabled = blocked;
    show(2, checklist, box('row between', button('Voltar ao plano', back), cut));
  }
  stage.tabIndex = -1;
  initial();
  return box('stack', steps, stage, error);
}

async function mountResources() {
  byId('theme').append(icon('theme'));
  installTheme(document.documentElement, byId('theme'));
  byId('close').addEventListener('click', () => byId('proposal').close());
  const refresh = byId('refresh');
  refresh.append(icon('refresh'));
  const status = byId('status');
  const tabs = document.querySelector('[role=tablist]');
  const views = byId('views');
  const pages = [
    ['overview', 'Visão geral', overview], ['providers', 'Provedores', providerView],
    ['fabric', 'Malha de GPU', fabricView], ['absorb', 'Absorção', absorption],
  ];
  function select() {
    const index = Math.max(0, pages.findIndex(([id]) => '#' + id === location.hash));
    for (let i = 0; i < pages.length; i++) {
      const active = i === index;
      const tab = tabs.children[i];
      tab.setAttribute('aria-selected', String(active));
      tab.tabIndex = active ? 0 : -1;
      views.children[i].hidden = !active;
    }
  }
  try {
    const data = await resourceRequest('overview');
    const panels = Object.fromEntries(pages.map(([id, , render]) => [id, render(data)]));
    for (const [id, name] of pages) {
      const tab = button(name, () => { location.hash = id; }, 'arca-button-quiet');
      tab.prepend(icon(id));
      tab.id = 'tab-' + id;
      tab.setAttribute('role', 'tab');
      tab.setAttribute('aria-controls', 'view-' + id);
      tabs.append(tab);
      const panel = panels[id];
      panel.id = 'view-' + id;
      panel.setAttribute('role', 'tabpanel');
      panel.setAttribute('aria-labelledby', tab.id);
      panel.tabIndex = 0;
      views.append(panel);
    }
    byId('scope').append(icon('layers'), data.tenant + ' / ' + data.workspace);
    byId('scope').hidden = false;
    const updated = element('span', '', 'Atualizado às ' + clock(data.asOf));
    refresh.prepend(updated);
    async function update() {
      if (refresh.disabled || document.hidden || document.querySelector('dialog[open]')) return;
      refresh.disabled = true;
      try {
        const snapshot = await resourceRequest('overview');
        if (snapshot.tenant !== data.tenant || snapshot.workspace !== data.workspace) {
          location.reload();
          return;
        }
        // Don't replace a focused control or an in-progress migration.
        if (views.contains(document.activeElement) || document.querySelector('dialog[open]')) return;
        const group = panels.providers.querySelector('[aria-pressed=true]').value;
        const next = { overview: overview(snapshot), providers: providerView(snapshot, group), fabric: fabricView(snapshot) };
        if (panels.absorb.querySelector('[data-initial=true]:not([aria-busy=true])')) {
          const source = panels.absorb.querySelector('select')?.value;
          const absorb = absorption(snapshot);
          if (snapshot.absorption.sources.some(s => s.id === source)) absorb.querySelector('select').value = source;
          next.absorb = absorb;
        }
        const draft = panels.fabric.querySelector('form[data-edited]');
        if (draft) next.fabric.querySelector('form').replaceWith(draft);
        for (const [id, panel] of Object.entries(next)) panels[id].replaceChildren(...panel.children);
        updated.textContent = 'Atualizado às ' + clock(snapshot.asOf);
        status.hidden = true;
        tick();
      } catch {
        status.textContent = 'Não foi possível atualizar. Exibindo os últimos dados disponíveis.';
        status.hidden = false;
      } finally {
        refresh.disabled = false;
      }
    }
    refresh.addEventListener('click', update);
    setInterval(update, 60000);
    status.hidden = true;
    select();
    window.addEventListener('hashchange', select);
    tabs.addEventListener('keydown', event => {
      const i = Array.from(tabs.children).indexOf(event.target);
      const n = pages.length;
      const keys = { ArrowLeft: (i + n - 1) % n, ArrowRight: (i + 1) % n, Home: 0, End: n - 1 };
      if (!Object.hasOwn(keys, event.key)) return;
      event.preventDefault();
      const next = tabs.children[keys[event.key]];
      next.focus();
      next.click();
    });
    tick();
    setInterval(tick, 1000);
  } catch {
    refresh.hidden = true;
    status.replaceChildren('Recursos indisponíveis. ', button('Tentar novamente', () => location.reload()));
  }
}

mountResources();
