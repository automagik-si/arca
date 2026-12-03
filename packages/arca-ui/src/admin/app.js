const ADMIN_API = '/admin/api';
const ID_ORIGIN = 'https://id.automagik.si';
const MAX_LOG_LINES = 200;
const MAX_LOG_LINE_LENGTH = 4096;
const MAX_EVENT_LENGTH = 16_384;

const navigationGroups = [
  ['Operações', [
    ['overview', 'Visão Geral', '◈'], ['nodes', 'Nós', '▤'],
    ['workloads', 'Workloads', '▦'], ['incidents', 'Incidentes', '△'],
  ]],
  ['Negócio', [['pricing', 'Precificação', '◇'], ['customers', 'Clientes', '◎'], ['invites', 'Convites', '↗']]],
  ['Economia', [['circuit', 'Custos & Circuito', '◫'], ['public', 'Público / IR', '◉']]],
  ['Sistema', [['settings', 'Configurações', '⚙']]],
];

const states = {
  online: ['Online', 'ready'], offline: ['Offline', 'bad'], draining: ['Drenando', 'warn'],
  running: ['Em execução', 'ready'], starting: ['Iniciando', 'work'], paused: ['Pausado', 'warn'],
  failed: ['Falhou', 'bad'], critical: ['Crítica', 'bad'], warning: ['Atenção', 'warn'],
  info: ['Informativa', 'work'], open: ['Aberto', 'warn'], resolved: ['Resolvido', 'ready'],
  assumed: ['Assumido', 'warn'], confirmed: ['Confirmado', 'ready'],
  active: ['Ativo', 'ready'], low: ['Saldo baixo', 'warn'], suspended: ['Suspenso', 'bad'],
  ready: ['Disponível', 'ready'], waiting_room: ['Aguardando aprovação', 'work'],
  declined: ['Recusado', 'neutral'], closed: ['Encerrado', 'neutral'],
  pending: ['Pendente', 'work'], used: ['Utilizado', 'neutral'],
  expired: ['Expirado', 'neutral'], revoked: ['Revogado', 'neutral'],
  healthy: ['Saudável', 'ready'], degraded: ['Degradado', 'warn'], down: ['Indisponível', 'bad'],
  configured: ['Configurado', 'ready'], missing: ['Ausente', 'neutral'],
};

const formatMoney = Object.fromEntries(['USD', 'BRL'].map((currency) =>
  [currency, new Intl.NumberFormat('pt-BR', { style: 'currency', currency })]));
const decimal = new Intl.NumberFormat('pt-BR', { maximumFractionDigits: 6 });
const dateTime = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short', timeZone: 'UTC' });

function money(minor, currency = 'BRL') {
  return Number.isSafeInteger(minor) && Object.hasOwn(formatMoney, currency)
    ? formatMoney[currency].format(minor / 100)
    : '—';
}

function percent(value) {
  return Number.isFinite(value) ? decimal.format(value) + '%' : '—';
}

function date(value) {
  const timestamp = value ? Date.parse(value) : NaN;
  return Number.isFinite(timestamp) ? dateTime.format(timestamp) + ' UTC' : '—';
}

export function parseMinor(value) {
  const match = /^(\d{1,9})(?:[.,](\d{1,2}))?$/.exec(value.trim());
  return match ? Number(match[1]) * 100 + Number((match[2] ?? '').padEnd(2, '0')) : null;
}

function httpsUrl(value) {
  if (typeof value !== 'string') return null;
  try {
    const url = new URL(value);
    if (url.protocol === 'https:' && !url.username && !url.password) return url;
  } catch {
    return null;
  }
  return null;
}

export function identityUrl(value) {
  const url = httpsUrl(value);
  return url?.origin === ID_ORIGIN ? url.href : ID_ORIGIN + '/';
}

function resource(collection, id, action = '') {
  if (typeof id !== 'string' || !id || id === '.' || id === '..') {
    throw new Error('Identificador inválido.');
  }
  return collection + '/' + encodeURIComponent(id) + (action ? '/' + action : '');
}

class AdminApiError extends Error {
  constructor(status, error) {
    super(typeof error?.message === 'string' ? error.message : 'Não foi possível concluir a solicitação.');
    this.status = status;
    this.code = error?.code;
    this.signInUrl = error?.signInUrl;
  }
}

async function request(path, { body, signal, stream = false, idempotencyKey, method = body === undefined ? 'GET' : 'POST' } = {}) {
  const headers = { Accept: stream ? 'text/event-stream' : 'application/json' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    headers['Idempotency-Key'] = idempotencyKey;
  }
  let response;
  try {
    response = await fetch(ADMIN_API + '/' + path, {
      method,
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new Error('Não foi possível se conectar à API.');
  }
  if (!response.ok) {
    const error = await response.json().catch(() => null);
    throw new AdminApiError(response.status, error?.error);
  }
  if (stream) return response;
  const payload = await response.json().catch(() => null);
  if (!payload || !Object.hasOwn(payload, 'data')) throw new Error('Resposta inesperada da API.');
  return payload.data;
}

function mutation(path, { bodyKey = false, ...options } = {}) {
  let previousBody;
  let idempotencyKey;
  return (body) => {
    const serialized = JSON.stringify(body);
    if (serialized !== previousBody) {
      idempotencyKey = crypto.randomUUID();
      previousBody = serialized;
    }
    return request(path, { ...options, body: bodyKey ? { ...body, idempotencyKey } : body, idempotencyKey });
  };
}

function list(value) {
  if (!Array.isArray(value)) throw new Error('Lista inválida na resposta da API.');
  return value;
}

async function optionalRead(path, signal) {
  try {
    return await request(path, { signal });
  } catch (error) {
    if (error.status === 404) return null;
    throw error;
  }
}

async function ownerResult(result, signal) {
  if (result?.state === 'working') {
    const poll = /^\/admin\/api\/((?:operations|approvals)\/[A-Za-z0-9_-]+)$/.exec(result.poll);
    if (!poll) throw new Error('Resposta inesperada da API.');
    for (let attempt = 0; attempt < 120 && result?.state === 'working'; attempt++) {
      await new Promise((resolve) => setTimeout(resolve, 500));
      result = await request(poll[1], { signal });
    }
  }
  if (result?.refused === 'capacity') throw new Error('Capacidade insuficiente para aprovar o tamanho.');
  if (result?.refused || result?.state === 'failed' || result?.state === 'refused') {
    throw new Error('A operação foi recusada. Atualize os dados e tente novamente.');
  }
  if (result?.approvalId || result?.accepted === true ||
      ['done', 'declined', 'revoked', 'used', 'expired'].includes(result?.state)) return result;
  throw new Error('Não foi possível confirmar o resultado. Atualize os dados antes de tentar novamente.');
}

async function ownerAssertion(publicKey, signal) {
  const credential = globalThis.PublicKeyCredential;
  if (!credential?.parseRequestOptionsFromJSON || !navigator.credentials) {
    throw new Error('Este navegador não oferece suporte a chaves de acesso.');
  }
  try {
    const assertion = await navigator.credentials.get({
      publicKey: credential.parseRequestOptionsFromJSON(publicKey), signal,
    });
    return assertion.toJSON();
  } catch {
    throw new Error('Não foi possível confirmar com a chave de acesso.');
  }
}

export async function* logEvents(body) {
  let pending = '';
  let event = '';
  let data = '';
  for await (const chunk of body.pipeThrough(new TextDecoderStream())) {
    pending += chunk;
    let newline;
    while ((newline = pending.indexOf('\n')) !== -1) {
      if (newline > MAX_EVENT_LENGTH) throw new Error('Evento de log acima do limite.');
      const line = pending.slice(0, newline).replace(/\r$/, '');
      pending = pending.slice(newline + 1);
      if (!line) {
        if (event === 'end') return;
        if (event === 'log' && data) {
          const entry = JSON.parse(data);
          if (typeof entry.line !== 'string') throw new Error('Linha de log inválida.');
          yield entry.line.slice(0, MAX_LOG_LINE_LENGTH);
        }
        event = '';
        data = '';
      } else if (line.startsWith('event:')) {
        event = line.slice(6).trim();
      } else if (line.startsWith('data:')) {
        data += line.slice(5).replace(/^ /, '') + '\n';
        if (data.length > MAX_EVENT_LENGTH) throw new Error('Evento de log acima do limite.');
      }
    }
    if (pending.length > MAX_EVENT_LENGTH) throw new Error('Evento de log acima do limite.');
  }
  throw new Error('Fluxo de logs interrompido.');
}

export function mountAdmin(document, { installTheme, renderCard, mountChiefOfStaff, createAdminEconomy }) {
  const byId = (id) => document.getElementById(id);
  const navigation = byId('navigation');
  const title = byId('page-title');
  const actions = byId('page-actions');
  const notice = byId('notice');
  const content = byId('content');
  const details = byId('details');
  const modal = byId('modal');
  const signOutButton = byId('sign-out');
  const sessionActions = signOutButton.parentElement;
  const sessionError = byId('session-error');
  const endSession = mutation('signout');

  let active = 'overview';
  let activeRead;
  let detailRead;
  let detailTrigger;
  let fieldCount = 0;
  let currency = 'USD';
  let priceRevision;
  const openSections = new Set();
  const priceEdits = new Map();
  const links = new Map();

  installTheme(document.documentElement, byId('theme-toggle'));

  function node(tag, className, value) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (value !== undefined && value !== null) element.textContent = value;
    return element;
  }

  function wrap(tag, className, children) {
    const element = node(tag, className);
    element.append(...children);
    return element;
  }

  function button(label, onClick, variant = '') {
    const element = node('button', 'arca-button arca-button-small ' + variant, label);
    element.type = 'button';
    if (onClick) element.addEventListener('click', onClick);
    return element;
  }

  function primary(label, onClick) {
    return button(label, onClick, 'arca-button-primary');
  }

  function field(label, control) {
    const caption = Object.assign(node('span', '', label), { id: 'field-label-' + ++fieldCount });
    control.classList.add('arca-field');
    control.setAttribute('aria-labelledby', caption.id);
    return wrap('label', 'field', [caption, control]);
  }

  function input(type, props = {}) {
    return Object.assign(node('input'), { type }, props);
  }

  function select(options) {
    return wrap('select', '', options.map(([value, label]) =>
      Object.assign(node('option', '', label), { value })));
  }

  function check(label, control) {
    return wrap('label', 'check', [control, node('span', '', label)]);
  }

  function badge(key) {
    const [label, tone] = Object.hasOwn(states, key) ? states[key] : ['Desconhecido', 'neutral'];
    const element = node('span', 'arca-pill badge', label);
    element.dataset.state = tone;
    return element;
  }

  function panel(label, ...items) {
    return wrap('section', 'panel', [node('h2', '', label), ...items]);
  }

  function stateBlock(heading, message, action) {
    return wrap('section', 'state', [
      node('h2', '', heading), node('p', '', message), ...(action ? [action] : []),
    ]);
  }

  function empty(message) {
    return node('p', 'arca-card arca-muted', message);
  }

  function loading(message = 'Carregando dados…') {
    const element = empty(message);
    element.setAttribute('role', 'status');
    return element;
  }

  function failure(error, retry, privateView = false) {
    const message = !privateView && error instanceof AdminApiError
      ? error.message : 'Verifique a conexão e tente novamente.';
    const element = stateBlock('Falha ao carregar', message, button('Tentar novamente', retry));
    element.querySelector('p').setAttribute('role', 'alert');
    return element;
  }

  function table(label, columns, rows, emptyText) {
    if (!rows.length) return empty(emptyText);
    const header = columns.map((column) => {
      const th = Object.assign(node('th', column === 'Ações' ? 'action-col' : '', column), { scope: 'col' });
      th.setAttribute('role', 'columnheader');
      return th;
    });
    const body = rows.map((row) => {
      const cells = row.map((value, index) => {
        const cellLabel = node('span', 'mobile-label', columns[index]);
        cellLabel.setAttribute('aria-hidden', 'true');
        const cell = wrap('td', '', [cellLabel, wrap('div', '', [value ?? '—'])]);
        cell.setAttribute('role', 'cell');
        return cell;
      });
      const tr = wrap('tr', '', cells);
      tr.setAttribute('role', 'row');
      return tr;
    });
    const headerRow = wrap('tr', '', header);
    headerRow.setAttribute('role', 'row');
    const head = wrap('thead', '', [headerRow]);
    const tbody = wrap('tbody', '', body);
    head.setAttribute('role', 'rowgroup');
    tbody.setAttribute('role', 'rowgroup');
    const grid = wrap('table', 'data-table', [head, tbody]);
    grid.setAttribute('role', 'table');
    grid.setAttribute('aria-label', label);
    return wrap('div', 'table-frame', [grid]);
  }

  function facts(entries) {
    return wrap('dl', 'detail-facts', entries.map(([label, value]) =>
      wrap('div', '', [node('dt', '', label), wrap('dd', '', [value ?? '—'])])));
  }

  function closeDetails(restoreFocus = true) {
    detailRead?.abort();
    details.hidden = true;
    details.replaceChildren();
    if (restoreFocus && detailTrigger?.isConnected) detailTrigger.focus();
    detailTrigger = null;
  }

  function openDetails(label, trigger) {
    chief.collapse(false);
    closeDetails(false);
    detailRead = new AbortController();
    detailTrigger = trigger;
    const heading = Object.assign(node('h2', '', label), { id: 'detail-title', tabIndex: -1 });
    const body = node('div', 'detail-body');
    details.replaceChildren(wrap('header', 'detail-header', [
      heading, button('Fechar painel', () => closeDetails()),
    ]), body);
    details.hidden = false;
    heading.focus();
    return { body, signal: detailRead.signal };
  }

  for (const [group, entries] of navigationGroups) {
    const section = wrap('div', 'nav-group', [node('p', 'nav-label', group)]);
    for (const [key, label, icon] of entries) {
      const link = button('', () => {
        if (key !== active) {
          notice.textContent = '';
          void load(key, true);
        }
      }, 'arca-button-quiet nav-link');
      const mark = node('span', 'nav-icon', icon);
      mark.setAttribute('aria-hidden', 'true');
      link.append(mark, node('span', '', label));
      section.append(link);
      links.set(key, { link, label });
    }
    navigation.append(section);
  }

  function authFailure(error) {
    if (error.status !== 401 && error.status !== 403) return false;
    activeRead?.abort();
    chief.disable();
    closeDetails(false);
    modal.close();
    modal.replaceChildren();
    navigation.hidden = true;
    byId('session-label').hidden = true;
    signOutButton.hidden = error.status === 401;
    sessionError.hidden = true;
    sessionError.textContent = '';
    actions.replaceChildren();
    notice.textContent = '';
    priceEdits.clear();
    priceRevision = undefined;
    openSections.clear();
    title.textContent = 'Administração';
    title.focus();
    content.setAttribute('aria-busy', 'false');
    if (error.status === 401) {
      sessionActions.append(signOutButton);
      const signIn = node('a', 'arca-button arca-button-primary', 'Entrar com Automagik ID');
      signIn.href = identityUrl(error.signInUrl);
      content.replaceChildren(stateBlock('Sessão necessária', 'Entre com sua conta Automagik ID para continuar.', signIn));
    } else {
      content.replaceChildren(stateBlock('Acesso restrito', 'Somente o proprietário pode acessar a administração.', signOutButton));
    }
    return true;
  }

  signOutButton.addEventListener('click', async () => {
    signOutButton.disabled = true;
    sessionError.hidden = true;
    let signedOut;
    try {
      signedOut = await endSession({});
      if (signedOut?.accepted !== true && signedOut?.state !== 'signed_out') {
        throw new Error('Resposta inesperada da API.');
      }
    } catch (error) {
      if (error.status === 401) {
        authFailure(error);
      } else {
        sessionError.textContent = 'Não foi possível sair. Tente novamente.';
        sessionError.hidden = false;
      }
      return;
    } finally {
      signOutButton.disabled = false;
    }
    authFailure(new AdminApiError(401, signedOut));
    if (signedOut?.signInUrl) return;
    const signIn = content.querySelector('a');
    try {
      await request('session');
    } catch (error) {
      if (error.status === 401 && signIn.isConnected) signIn.href = identityUrl(error.signInUrl);
    }
  });

  async function authenticate() {
    content.setAttribute('aria-busy', 'true');
    content.replaceChildren(loading('Verificando sessão…'));
    try {
      const session = await request('session');
      if (session?.role !== 'owner') throw new AdminApiError(403);
      navigation.hidden = false;
      byId('session-label').hidden = false;
      sessionActions.append(signOutButton);
      signOutButton.hidden = false;
      chief.enable();
      await load('overview');
    } catch (error) {
      if (!authFailure(error)) {
        content.setAttribute('aria-busy', 'false');
        content.replaceChildren(failure(error, authenticate));
      }
    }
  }

  const economy = createAdminEconomy(document, {
    node, wrap, panel, empty, loading, button, primary, field, select, badge, table, meter,
    authFailure, notice, openDetails, closeDetails, modalForm, request, mutation,
    runBuildInPublic: () => void chief.runBuildInPublic(),
  });
  const views = {
    overview: ['overview', overview], nodes: ['nodes', nodes], workloads: ['workloads', workloads],
    incidents: ['incidents', incidents], pricing: ['prices', pricing], customers: ['customers', customers],
    invites: ['invites', invites], settings: ['settings', settings],
    circuit: [circuitPath, economy.circuit], public: [investorLinksPath, economy.publicAndInvestor],
  };

  async function load(key = active, focus = false) {
    activeRead?.abort();
    closeDetails(false);
    activeRead = new AbortController();
    const { signal } = activeRead;
    active = key;
    const current = links.get(key);
    for (const { link } of links.values()) link.removeAttribute('aria-current');
    current.link.setAttribute('aria-current', 'page');
    title.textContent = current.label;
    if (focus) title.focus();
    actions.replaceChildren(button('Atualizar', () => void load()));
    content.setAttribute('aria-busy', 'true');
    content.replaceChildren(loading());
    try {
      const [path, display] = views[key];
      const data = await request(path, { signal });
      if (!signal.aborted) content.replaceChildren(...display(data, signal));
    } catch (error) {
      if (!signal.aborted && !authFailure(error)) {
        actions.replaceChildren();
        content.replaceChildren(failure(error, () => void load(), ['settings', 'public', 'circuit'].includes(key)));
      }
    } finally {
      if (!signal.aborted) content.setAttribute('aria-busy', 'false');
    }
  }

  function modalForm(label, explanation, fields, submitLabel, submit, onSuccess, privateView = false) {
    const heading = Object.assign(node('h2', '', label), { id: 'modal-title' });
    const form = node('form', 'form');
    const error = node('p', 'arca-error');
    error.setAttribute('role', 'alert');
    const cancel = button('Cancelar', () => modal.close());
    const confirm = primary(submitLabel);
    confirm.type = 'submit';
    const controls = wrap('fieldset', 'modal-controls', [
      ...fields, error, wrap('div', 'actions', [cancel, confirm]),
    ]);
    form.append(heading, ...(explanation ? [explanation] : []), controls);
    function preventClose(event) {
      if (controls.disabled) event.preventDefault();
    }
    modal.oncancel = preventClose;
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (controls.disabled) return;
      controls.disabled = true;
      form.setAttribute('aria-busy', 'true');
      error.textContent = '';
      let result;
      try {
        result = await submit();
      } catch (reason) {
        if (reason?.name === 'AbortError') {
          if (modal.open) modal.close();
          return;
        }
        if (form.isConnected && !authFailure(reason)) {
          error.textContent = privateView ? 'Não foi possível concluir a ação. Tente novamente.' : reason.message;
        }
        return;
      } finally {
        controls.disabled = false;
        form.removeAttribute('aria-busy');
      }
      if (form.isConnected) {
        modal.close();
        onSuccess?.(result);
      }
    });
    modal.replaceChildren(form);
    modal.showModal();
  }

  function reloadAfter(message) {
    notice.textContent = message;
    void load(active, true);
  }

  function confirmation(label, explanation, path, success, privateView = false) {
    const submit = mutation(path);
    modalForm(label, node('p', 'arca-muted', explanation), [], 'Confirmar',
      () => submit({}), () => reloadAfter(success), privateView);
  }

  function ownerForm({ label, explanation, path, success, fields = [], read = () => ({}),
    submitLabel = 'Confirmar', privateView = false, bodyKey = false, clear }) {
    const { signal } = activeRead;
    const submit = mutation(path, { signal, bodyKey });
    function completed(result) {
      const inviteStatus = result.invite?.state ?? result.state;
      const message = inviteStatus === 'used' ? 'O convite já foi utilizado.'
        : inviteStatus === 'expired' ? 'O convite já expirou.' : success;
      reloadAfter(result.state === 'done' && typeof result.says === 'string' && !privateView ? result.says : message);
    }
    modalForm(label, node('p', 'arca-muted', explanation), fields, submitLabel,
      async () => {
        const result = await ownerResult(await submit(read()), signal);
        if (result.approvalId) {
          if (!result.publicKey || typeof result.statement !== 'string' || !/[^\s\p{C}]/u.test(result.statement)) {
            throw new Error('A API não enviou uma solicitação válida para assinatura.');
          }
          resource('approvals', result.approvalId);
        }
        clear?.();
        return result;
      }, (result) => {
        if (!result.approvalId) {
          completed(result);
          return;
        }
        let finish = mutation(resource('approvals', result.approvalId), { signal });
        const statement = privateView ? explanation : result.statement.replace(/\p{C}/gu, (character) =>
          '[U+' + character.codePointAt(0).toString(16).toUpperCase().padStart(4, '0') + ']');
        const publicSummary = !privateView && typeof result.says === 'string' && result.says !== result.statement;
        let assertion;
        modalForm('Confirmar com chave de acesso', publicSummary ? node('p', 'arca-muted', result.says) : null,
          [node('p', 'arca-muted', statement)], 'Usar chave de acesso', async () => {
            assertion ??= await ownerAssertion(result.publicKey, signal);
            let response;
            try {
              response = await finish({ assertion });
            } catch (error) {
              if (error instanceof AdminApiError) {
                assertion = undefined;
                finish = mutation(resource('approvals', result.approvalId), { signal });
              }
              throw error;
            }
            const completed = await ownerResult(response, signal);
            if (completed.approvalId) throw new Error('A confirmação da operação ainda está pendente.');
            return completed;
          }, completed, privateView);
      }, privateView);
  }

  function optionalSection(key, label, signal, render, privateView = false) {
    const body = node('div', 'content');
    const disclosure = wrap('details', 'panel', [node('summary', '', label), body]);
    disclosure.open = openSections.has(key);
    async function read() {
      body.replaceChildren(loading());
      try {
        await render(body, signal);
      } catch (error) {
        if (!signal.aborted && !authFailure(error)) {
          body.replaceChildren(failure(error, () => void read(), privateView));
        }
      }
    }
    let loaded = false;
    disclosure.addEventListener('toggle', () => {
      if (signal.aborted) return;
      if (disclosure.open) {
        openSections.add(key);
        if (!loaded) {
          loaded = true;
          void read();
        }
      } else {
        openSections.delete(key);
      }
    });
    return disclosure;
  }

  function meter(label, value, maximum = 100) {
    const element = node('progress', 'meter');
    element.setAttribute('aria-label', label);
    element.max = maximum;
    if (Number.isFinite(value)) element.value = Math.max(0, Math.min(maximum, value));
    return element;
  }

  function utilization(label, value) {
    if (!Number.isFinite(value)) return '—';
    return wrap('div', 'numeric', [node('span', '', percent(value)), meter(label, value)]);
  }

  function overview(data) {
    if (data === null) return [empty('Ainda não há dados da frota.')];
    const { nodes: fleet, workloads: services, activeIncidents, finance, health } = data;
    const kpis = [
      ['Nós online', fleet.online, fleet.total + ' na frota'],
      ['Workloads em execução', services.running, services.total + ' no total'],
      ['Incidentes ativos', activeIncidents, ''],
      ['Receita recorrente mensal', money(finance.mrrMinor, finance.currency), 'Margem ' + percent(finance.marginPercent)],
    ];
    const metrics = wrap('dl', 'metrics', kpis.map(([label, value, note]) =>
      wrap('div', 'metric', [node('dt', '', label), node('dd', 'metric-value', value), node('dd', 'metric-note', note)])));
    const scale = Math.max(finance.mrrMinor, finance.opexMinor, 1);
    const revenue = panel('Receita e Opex (30 dias)', ...[
      ['Receita recorrente', finance.mrrMinor], ['Opex', finance.opexMinor],
    ].map(([label, minor]) => wrap('div', '', [
      wrap('div', 'panel-heading', [node('span', '', label), node('strong', 'numeric', money(minor, finance.currency))]),
      meter(label, minor, scale),
    ])));
    const healthList = list(health).map(({ label, state, detail }) => wrap('li', 'health-line', [
      wrap('div', '', [node('strong', '', label), node('span', 'subtle', detail)]), badge(state),
    ]));
    const healthPanel = panel('Saúde da frota', healthList.length
      ? wrap('ul', 'health-list', healthList) : empty('Nenhum indicador de saúde disponível.'));
    if (data.statusCard) healthPanel.append(renderCard(document, data.statusCard));
    return [metrics, wrap('div', 'columns', [revenue, healthPanel])];
  }

  function pairNode() {
    const link = input('password', { required: true, maxLength: 4096, autocomplete: 'off', spellcheck: false });
    const submit = mutation('nodes/pair');
    modalForm('Parear nó', node('p', 'arca-muted', 'Informe o link de pareamento emitido pelo nó.'),
      [field('Link de pareamento', link)], 'Parear',
      () => {
        if (!link.value.trim()) throw new Error('Informe o link de pareamento.');
        return submit({ pairingLink: link.value.trim() });
      }, () => reloadAfter('Pareamento solicitado.'));
  }

  function nodes(data) {
    const rows = list(data.items).map((item) => [
      wrap('div', '', [node('strong', '', item.name), node('span', 'subtle', item.role)]),
      badge(item.status),
      ...[['cpu', 'CPU'], ['ram', 'RAM'], ['disk', 'Disco'], ['gpu', 'GPU']].map(([key, label]) =>
        utilization(label + ' de ' + item.name, item.telemetry[key])),
      item.status === 'online' ? button('Drenar', () => confirmation('Drenar nó',
        'Solicitar drenagem de ' + item.name + '?', resource('nodes', item.id, 'drain'), 'Drenagem solicitada.')) : '—',
    ]);
    actions.prepend(primary('Parear nó', pairNode));
    return [table('Nós da frota', ['Nó', 'Estado', 'CPU', 'RAM', 'Disco', 'GPU', 'Ações'], rows, 'Nenhum nó cadastrado.')];
  }

  function showLogs(item, trigger) {
    const { body, signal } = openDetails('Logs · ' + item.name, trigger);
    const status = node('p', 'arca-muted', 'Conectando aos logs…');
    status.setAttribute('role', 'status');
    const output = Object.assign(node('pre', 'scroll-log'), { tabIndex: 0 });
    output.setAttribute('aria-label', 'Linhas de log');
    body.append(status, output);
    void streamLogs();

    async function streamLogs() {
      const lines = [];
      try {
        const response = await request(resource('workloads', item.id, 'logs'), { signal, stream: true });
        if (!response.body || !/^text\/event-stream\b/i.test(response.headers.get('Content-Type') ?? '')) {
          throw new Error('Formato de log inválido.');
        }
        status.textContent = 'Aguardando linhas de log…';
        for await (const line of logEvents(response.body)) {
          if (signal.aborted) return;
          if (!lines.length) status.textContent = 'Recebendo logs';
          lines.push(line);
          if (lines.length > MAX_LOG_LINES) lines.shift();
          const follow = output.scrollHeight - output.scrollTop - output.clientHeight < 24;
          output.textContent = lines.join('\n');
          if (follow) output.scrollTop = output.scrollHeight;
        }
        if (!signal.aborted) status.textContent = lines.length ? 'Fluxo encerrado.' : 'Nenhum log disponível.';
      } catch (error) {
        if (!signal.aborted && !authFailure(error)) {
          status.textContent = 'Não foi possível acompanhar os logs.';
          body.append(button('Reconectar', () => showLogs(item, trigger)));
        }
      }
    }
  }

  function moveWorkload(item) {
    const target = select([['', 'Buscando nós disponíveis…']]);
    target.required = true;
    const submit = mutation(resource('workloads', item.id, 'move'));
    const controller = new AbortController();
    modal.addEventListener('close', () => controller.abort(), { once: true });
    modalForm('Mover workload', node('p', 'arca-muted', item.name),
      [field('Nó de destino', target)], 'Mover',
      () => submit({ targetNodeId: target.value }),
      () => reloadAfter('Movimentação solicitada.'));
    void loadTargets();

    async function loadTargets() {
      const { signal } = controller;
      try {
        const data = await request('nodes', { signal });
        if (signal.aborted) return;
        const choices = list(data.items).filter((entry) => entry.status === 'online' && entry.id !== item.nodeId);
        const placeholder = choices.length ? 'Selecione um nó' : 'Nenhum nó disponível';
        target.replaceChildren(...select([['', placeholder], ...choices.map(({ id, name }) => [id, name])]).children);
      } catch (error) {
        if (!signal.aborted && !authFailure(error)) {
          target.options[0].textContent = 'Erro ao carregar nós. Reabra a ação para tentar novamente.';
        }
      }
    }
  }

  function workloads(data) {
    const items = list(data.items);
    const search = input('search', { placeholder: 'Nome, projeto ou cliente', maxLength: 200 });
    const status = select([['', 'Todos os estados'], ...['running', 'starting', 'paused', 'failed']
      .map((key) => [key, states[key][0]])]);
    const hosts = new Map(items.map(({ nodeId, nodeName }) => [nodeId, nodeName]));
    const host = select([['', 'Todos os nós'], ...hosts]);
    const results = node('div');
    const show = () => {
      const query = search.value.trim().toLocaleLowerCase('pt-BR');
      const filtered = items.filter((item) =>
        (!status.value || item.status === status.value) && (!host.value || item.nodeId === host.value) &&
        [item.name, item.project, item.tenantName].some((value) => value.toLocaleLowerCase('pt-BR').includes(query)));
      const rows = filtered.map((item) => {
        const logs = button('Logs', () => showLogs(item, logs));
        return [
          wrap('div', '', [node('strong', '', item.name), node('span', 'subtle', item.project)]),
          item.tenantName, item.nodeName, badge(item.status),
          decimal.format(item.vcpu) + ' vCPU · ' + decimal.format(item.ramGiB) + ' GiB',
          wrap('div', 'actions', [logs, button('Mover nó', () => moveWorkload(item)),
            button('Reiniciar', () => confirmation('Reiniciar workload', 'Solicitar reinício de ' + item.name + '?',
              resource('workloads', item.id, 'restart'), 'Reinício solicitado.'))]),
        ];
      });
      results.replaceChildren(table('Workloads', ['Serviço / Projeto', 'Cliente', 'Nó', 'Estado', 'Recursos', 'Ações'],
        rows, items.length ? 'Nenhum workload corresponde aos filtros.' : 'Nenhum workload cadastrado.'));
    };
    search.addEventListener('input', show);
    status.addEventListener('change', show);
    host.addEventListener('change', show);
    show();
    return [wrap('div', 'toolbar', [field('Buscar workloads', search), field('Estado', status), field('Nó', host)]), results];
  }

  function incidents(data) {
    const items = list(data.items);
    const filter = select([['', 'Todas as severidades'], ...['critical', 'warning', 'info'].map((key) => [key, states[key][0]])]);
    const results = node('div');
    const show = () => {
      const rows = items.filter((item) => !filter.value || item.severity === filter.value).map((item) => {
        const trigger = button('Ver detalhes', () => {
          const { body } = openDetails('Incidente · ' + item.title, trigger);
          body.append(facts([
            ['Severidade', badge(item.severity)], ['Estado', badge(item.status)], ['Detectado em', date(item.startedAt)],
            ['Origem', item.source], ['Descrição', item.description],
          ]));
        });
        return [
          wrap('div', '', [node('strong', '', item.title), node('span', 'subtle', item.source)]),
          badge(item.severity), badge(item.status), date(item.startedAt), trigger,
        ];
      });
      results.replaceChildren(table('Incidentes', ['Incidente', 'Severidade', 'Estado', 'Detectado em', 'Ações'], rows,
        items.length ? 'Nenhum incidente com esta severidade.' : 'Nenhum incidente registrado.'));
    };
    filter.addEventListener('change', show);
    show();
    return [wrap('div', 'toolbar', [field('Severidade', filter)]), results];
  }

  function priceKey(skuId, unit) {
    return JSON.stringify([skuId, unit]);
  }

  function priceAmount(item, unit) {
    return priceEdits.get(priceKey(item.id, unit))?.monthlyMinor ?? item.prices[unit].monthlyMinor;
  }

  function pricing(data) {
    const items = list(data.items);
    if (priceRevision !== undefined && data.revision !== priceRevision && priceEdits.size) {
      priceEdits.clear();
      notice.textContent = 'O catálogo mudou. Revise a versão atual antes de editar.';
    }
    priceRevision = data.revision;
    const matrix = node('div', 'content');
    const show = () => {
      const switches = ['USD', 'BRL'].map((unit) => {
        const toggle = button(unit, () => {
          currency = unit;
          show();
          matrix.querySelector('[aria-pressed="true"]').focus();
        }, 'arca-button-quiet');
        toggle.setAttribute('aria-pressed', String(unit === currency));
        return toggle;
      });
      const segments = wrap('div', 'segments', switches);
      segments.setAttribute('role', 'group');
      segments.setAttribute('aria-label', 'Moeda');
      const belowCost = items.some((item) => ['USD', 'BRL']
        .some((unit) => priceAmount(item, unit) < item.prices[unit].costMinor));
      const rows = items.map((item) => {
        const { costMinor } = item.prices[currency];
        const amount = priceAmount(item, currency);
        const key = priceKey(item.id, currency);
        const edit = button('Editar preço', () => editPrice(item, currency, show));
        const controls = [edit];
        if (priceEdits.has(key)) controls.push(button('Restaurar', () => {
          priceEdits.delete(key);
          show();
        }));
        return [
          wrap('div', '', [node('strong', '', item.name), node('span', 'subtle', item.description)]),
          badge(item.basis), money(costMinor, currency),
          wrap('div', '', [
            node('strong', '', money(amount, currency)),
            ...(amount < costMinor ? [node('span', 'subtle', 'Abaixo do custo')] : []),
          ]),
          wrap('div', 'actions', controls),
        ];
      });
      const toolbar = wrap('div', 'toolbar', [segments, node('p', 'arca-muted', 'Versão ' + data.revision)]);
      matrix.replaceChildren(toolbar);
      if (belowCost) matrix.append(belowCostWarning());
      matrix.append(table('Matriz de precificação', ['Oferta', 'Base', 'Custo mensal', 'Preço mensal', 'Ações'],
        rows, 'Nenhuma oferta cadastrada.'));
      actions.querySelector('[data-publish]')?.remove();
      if (items.length) {
        const publish = primary('Publicar preços', () => publishPrices(data.revision, belowCost));
        publish.dataset.publish = '';
        actions.prepend(publish);
      }
    };
    show();
    return [matrix];
  }

  function editPrice(item, unit, refresh) {
    const current = priceAmount(item, unit);
    const amount = input('text', {
      required: true, inputMode: 'decimal', maxLength: 12, value: (current / 100).toFixed(2).replace('.', ','),
    });
    modalForm('Editar preço', node('p', 'arca-muted', item.name),
      [field('Preço mensal (' + unit + ')', amount)], 'Aplicar ao rascunho',
      () => {
        const minor = parseMinor(amount.value);
        if (minor === null) throw new Error('Informe um preço válido com até duas casas decimais.');
        const key = priceKey(item.id, unit);
        if (minor === item.prices[unit].monthlyMinor) priceEdits.delete(key);
        else priceEdits.set(key, { skuId: item.id, currency: unit, monthlyMinor: minor });
      }, refresh);
  }

  function belowCostWarning() {
    return wrap('p', 'warning', [
      node('strong', '', 'OverrideBelowCost'), ' · Há preços abaixo do custo.',
    ]);
  }

  function publishPrices(revision, belowCost) {
    const submit = mutation('prices/publish');
    const approve = input('checkbox', { required: belowCost });
    const warning = belowCostWarning();
    const acknowledgment = check('Confirmo a publicação abaixo do custo', approve);
    warning.hidden = acknowledgment.hidden = !belowCost;
    modalForm('Publicar preços', node('p', 'arca-muted', 'Confirme a publicação da matriz de preços.'),
      [warning, acknowledgment], 'Publicar',
      async () => {
        try {
          await submit({
            revision, overrides: [...priceEdits.values()], overrideBelowCost: approve.checked,
          });
        } catch (error) {
          if (error.code === 'OverrideBelowCost') {
            approve.checked = false;
            approve.required = true;
            warning.hidden = acknowledgment.hidden = false;
          }
          throw error;
        }
      }, () => {
        priceEdits.clear();
        reloadAfter('Preços publicados.');
      });
  }

  function showLedger(item, trigger) {
    const { body, signal } = openDetails('Histórico · ' + item.name, trigger);
    body.append(loading('Carregando histórico…'));
    void readLedger();

    async function readLedger() {
      try {
        const data = await request(resource('customers', item.id, 'ledger'), { signal });
        if (signal.aborted) return;
        const entries = list(data.items).map((entry) => nodeEntry(entry, item.currency));
        body.replaceChildren(entries.length ? wrap('ul', 'health-list', entries) : empty('Nenhuma movimentação registrada.'));
      } catch (error) {
        if (!signal.aborted && !authFailure(error)) {
          body.replaceChildren(failure(error, () => showLedger(item, trigger)));
        }
      }
    }
  }

  function nodeEntry(entry, unit) {
    return wrap('li', 'health-line', [
      wrap('div', '', [
        node('strong', '', entry.description),
        node('span', 'subtle', date(entry.createdAt)),
        ...(entry.ptaxDate ? [node('span', 'subtle', 'PTAX de ' + entry.ptaxDate)] : []),
      ]),
      wrap('div', 'numeric', [
        node('strong', '', money(entry.amountMinor, unit)),
        node('span', 'subtle', 'Saldo ' + money(entry.balanceMinor, unit)),
      ]),
    ]);
  }

  function grantCredit(item, quote) {
    const amount = input('text', { required: true, inputMode: 'decimal', maxLength: 12 });
    const submit = mutation(resource('customers', item.id, 'credits'));
    const reference = node('p', 'arca-muted',
      'PTAX BCB de ' + quote.date + ' · ' + decimal.format(quote.brlPerUsd) + ' BRL por USD');
    const estimate = node('p', 'arca-muted');
    estimate.setAttribute('role', 'status');
    amount.addEventListener('input', () => {
      const brlMinor = parseMinor(amount.value);
      const estimatedMinor = item.currency === 'USD' ? Math.round(brlMinor / quote.brlPerUsd) : brlMinor;
      estimate.textContent = brlMinor > 0 ? 'Crédito estimado ' + money(estimatedMinor, item.currency) : '';
    });
    modalForm('Conceder crédito', node('p', 'arca-muted', item.name),
      [reference, field('Valor em BRL', amount), estimate], 'Conceder',
      () => {
        const amountBrlMinor = parseMinor(amount.value);
        if (!amountBrlMinor) throw new Error('Informe um valor em BRL maior que zero.');
        return submit({ amountBrlMinor, ptaxId: quote.id });
      }, () => reloadAfter('Crédito concedido.'));
  }

  async function readItems(path, key, signal) {
    const data = await optionalRead(path, signal);
    return list(data?.[key] ?? data?.items ?? []);
  }

  function queueLine(label, detail, controls) {
    return wrap('li', 'health-line', [
      wrap('div', '', [node('strong', '', label), node('span', 'subtle', detail)]),
      wrap('div', 'actions', controls),
    ]);
  }

  function queuePanel(label, rows) {
    return panel(label, wrap('ul', 'health-list', rows));
  }

  function requestQueues(requests, removals, pendingCustomers = []) {
    const signups = new Map(pendingCustomers.map(({ id, name }) => [id, { customerId: id, displayName: name }]));
    const sizes = [];
    for (const item of requests) {
      if (item.kind === 'person') signups.set(item.customerId, item);
      if (item.kind === 'size') sizes.push(item);
    }
    const approvals = [...signups.values()].map((item) => queueLine(
      item.displayName, [item.customerId, date(item.requestedAt)].join(' · '), [
        button('Aprovar cadastro', () => ownerForm({
          label: 'Aprovar cadastro', explanation: 'Aprovar o cadastro de ' + item.displayName + '?',
          path: resource('customers', item.customerId, 'approve'), success: 'Cadastro aprovado.',
        })),
      ]));
    const sizeRows = sizes.map((item) => {
      const size = item.size?.title ?? item.size?.name;
      const subject = item.name + ' · ' + item.displayName;
      const resources = [size, item.size?.vcpu != null ? item.size.vcpu + ' vCPU' : null,
        item.size?.memoryGb != null ? item.size.memoryGb + ' GiB de RAM' : null,
        item.size?.diskGb != null ? item.size.diskGb + ' GiB de disco' : null].filter(Boolean).join(' · ');
      return queueLine(subject, resources, [
        button('Aprovar tamanho', () => ownerForm({
          label: 'Aprovar tamanho', explanation: subject + ' · ' + resources,
          path: resource('projects', item.projectId, 'approve-size'), success: 'Tamanho aprovado.',
        })),
        button('Recusar tamanho', () => ownerForm({
          label: 'Recusar tamanho', explanation: 'Recusar o tamanho solicitado para ' + subject + '?',
          path: resource('projects', item.projectId, 'decline-size'), success: 'Pedido de tamanho recusado.',
        })),
      ]);
    });
    const removalRows = removals.map((item) => {
      const project = item.project?.name;
      const target = item.service ? item.service + ' · ' + project : project + ' (projeto inteiro)';
      const parts = (item.parts ?? []).map(({ title, name }) => title ?? name);
      const source = item.byOwner ? 'Solicitada pelo proprietário' : item.displayName;
      return queueLine(target, [source, ...parts].join(' · '), [
        button('Aprovar remoção', () => ownerForm({
          label: 'Aprovar remoção', explanation: 'A remoção de ' + target + ' apaga os recursos selecionados. Continuar?',
          path: resource('removals', item.id, 'approve'), success: 'Remoção aprovada.',
        })),
        button('Recusar remoção', () => ownerForm({
          label: 'Recusar remoção', explanation: 'Recusar a remoção de ' + target + '?',
          path: resource('removals', item.id, 'decline'), success: 'Pedido de remoção recusado.',
        })),
      ]);
    });
    return [
      ['Cadastros pendentes', approvals], ['Pedidos de tamanho', sizeRows], ['Pedidos de remoção', removalRows],
    ].filter(([, rows]) => rows.length).map(([label, rows]) => queuePanel(label, rows));
  }

  function pendingSignup(item) {
    return ['pending', 'waiting'].includes(item.status);
  }

  function showCustomer(item, trigger) {
    const { body, signal } = openDetails('Cliente · ' + item.name, trigger);
    const overview = facts([['Conta', node('span', '', item.id)], ['Estado', badge(pendingSignup(item) ? 'pending' : item.status)],
      ['Saldo', money(item.balanceMinor, item.currency)]]);
    const projects = node('div', 'content');
    const requests = node('div', 'content');
    body.append(overview, projects, requests);
    void readProjects();
    void readPending();

    async function readProjects() {
      projects.replaceChildren(loading('Carregando projetos…'));
      try {
        const data = await optionalRead(resource('customers', item.id), signal);
        if (signal.aborted) return;
        const rows = list(data?.projects ?? item.projects ?? []).map((project) => {
          const state = project.state ?? project.status;
          const controls = ['waiting_room', 'declined', 'pending'].includes(state) ? [] : [
            button('Remover projeto', () => ownerForm({
              label: 'Remover projeto', explanation: 'Remover permanentemente ' + project.name + ' e todos os seus recursos?',
              path: resource('projects', project.id, 'remove'), success: 'Projeto removido.', bodyKey: true,
            })),
          ];
          return queueLine(project.name, [project.size?.title, states[state]?.[0]].filter(Boolean).join(' · '), controls);
        });
        projects.replaceChildren(rows.length ? queuePanel('Projetos', rows) :
          panel('Projetos', empty('Nenhum projeto listado.')));
        const closeBlock = data?.closeBlock ?? item.closeBlock;
        if (typeof closeBlock === 'string' && closeBlock) {
          projects.append(node('p', 'arca-muted', closeBlock));
        } else if (item.status !== 'closed' && data?.state !== 'closed') {
          projects.append(wrap('div', 'actions', [button('Encerrar conta', () => ownerForm({
            label: 'Encerrar conta', explanation: 'Encerrar permanentemente a conta de ' + item.name +
              '? O saldo restante poderá ser baixado.',
            path: resource('customers', item.id, 'close'), success: 'Conta encerrada.',
          }))]));
        }
      } catch (error) {
        if (!signal.aborted && !authFailure(error)) projects.replaceChildren(failure(error, readProjects));
      }
    }

    async function readPending() {
      requests.replaceChildren(loading('Carregando solicitações…'));
      try {
        const [waiting, removals] = await Promise.all([
          readItems('requests', 'requests', signal), readItems('removals', 'removals', signal),
        ]);
        if (signal.aborted) return;
        const panels = requestQueues(waiting.filter((entry) => entry.customerId === item.id),
          removals.filter((entry) => entry.customerId === item.id), pendingSignup(item) ? [item] : []);
        requests.replaceChildren(...(panels.length ? panels : [empty('Nenhuma solicitação pendente para esta conta.')]));
      } catch (error) {
        if (!signal.aborted && !authFailure(error)) requests.replaceChildren(failure(error, readPending));
      }
    }
  }

  function customers(data, signal) {
    const quote = data.ptax;
    const rateAvailable = typeof quote?.id === 'string' && Number.isFinite(quote.brlPerUsd) && quote.brlPerUsd > 0;
    const items = list(data.items);
    const rows = items.map((item) => {
      const ledger = button('Histórico', () => showLedger(item, ledger));
      const grant = button('Conceder crédito', () => grantCredit(item, quote));
      const detail = button('Ver cliente', () => showCustomer(item, detail));
      grant.disabled = !rateAvailable || pendingSignup(item) || item.status === 'closed';
      return [
        node('strong', '', item.name), badge(pendingSignup(item) ? 'pending' : item.status), money(item.balanceMinor, item.currency),
        wrap('div', 'actions', [detail, ledger, grant]),
      ];
    });
    return [
      node('p', 'arca-muted', rateAvailable
        ? 'PTAX BCB de ' + quote.date + ' · ' + decimal.format(quote.brlPerUsd) + ' BRL por USD'
        : 'Cotação PTAX indisponível. Aguarde uma cotação para conceder créditos.'),
      optionalSection('requests', 'Solicitações pendentes', signal, async (body) => {
        const [requests, removals] = await Promise.all([
          readItems('requests', 'requests', signal), readItems('removals', 'removals', signal),
        ]);
        if (signal.aborted) return;
        const panels = requestQueues(requests, removals, items.filter(pendingSignup));
        body.replaceChildren(...(panels.length ? panels : [empty('Nenhuma solicitação pendente.')]));
      }),
      table('Clientes', ['Cliente', 'Estado', 'Saldo', 'Ações'], rows, 'Nenhum cliente cadastrado.'),
    ];
  }

  async function copyInvite(item, trigger) {
    const url = httpsUrl(item.link);
    if (!url) return;
    try {
      await document.defaultView.navigator.clipboard.writeText(url.href);
      if (trigger.isConnected) notice.textContent = 'Link copiado.';
    } catch {
      if (!trigger.isConnected) return;
      const { body } = openDetails('Link do convite', trigger);
      const link = input('text', { readOnly: true, value: url.href });
      body.append(node('p', 'arca-muted', 'Selecione o endereço para copiar o link.'),
        field('Endereço do convite', link));
      link.focus();
      link.select();
    }
  }

  function invites(data) {
    const items = list(data.items);
    const name = input('text', { required: true, maxLength: 120, autocomplete: 'off' });
    const credit = input('text', { required: true, inputMode: 'decimal', maxLength: 12 });
    const createAutomagik = input('checkbox');
    const error = node('p', 'arca-error');
    error.setAttribute('role', 'alert');
    const submit = primary('Criar convite');
    submit.type = 'submit';
    const createInvite = mutation('invites');
    const controls = wrap('fieldset', 'modal-controls', [
      wrap('div', 'field-pair', [field('Nome do destinatário', name), field('Crédito de uso único (BRL)', credit)]),
      check('Criar Automagik', createAutomagik), error, wrap('div', 'actions', [submit]),
    ]);
    const form = wrap('form', 'form', [controls]);
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (controls.disabled) return;
      const person = name.value.trim();
      const creditBrlMinor = parseMinor(credit.value);
      if (!person || creditBrlMinor === null) {
        error.textContent = 'Informe o nome e um valor de crédito válido.';
        return;
      }
      const { signal } = activeRead;
      controls.disabled = true;
      form.setAttribute('aria-busy', 'true');
      error.textContent = '';
      try {
        await createInvite({ name: person, creditBrlMinor, createAutomagik: createAutomagik.checked });
        if (!signal.aborted) reloadAfter('Convite criado.');
      } catch (reason) {
        if (!signal.aborted && !authFailure(reason)) error.textContent = reason.message;
      } finally {
        controls.disabled = false;
        form.removeAttribute('aria-busy');
      }
    });
    const rows = items.map((item) => {
      const canCopy = item.status === 'pending' && httpsUrl(item.link);
      const copy = button('Copiar link', () => void copyInvite(item, copy));
      const revoke = button('Revogar', () => ownerForm({
        label: 'Revogar convite', explanation: 'Revogar o convite de ' + item.name + '? O link deixará de funcionar.',
        path: resource('invites', item.id, 'revoke'), success: 'Convite revogado.',
      }));
      const controls = canCopy ? [copy, revoke] : [revoke];
      return [node('strong', '', item.name), money(item.creditBrlMinor), item.createAutomagik ? 'Sim' : 'Não',
        badge(item.status), date(item.expiresAt), item.status === 'pending' ? wrap('div', 'actions', controls) : '—'];
    });
    return [panel('Novo convite', form), table('Convites', ['Destinatário', 'Crédito', 'Automagik', 'Estado',
      'Expira em', 'Ações'], rows, 'Nenhum convite criado.')];
  }

  function editProjectLimit(current) {
    const limit = input('text', { inputMode: 'numeric', value: Number.isSafeInteger(current) ? String(current) : '' });
    ownerForm({
      label: 'Editar limite de projetos', explanation: 'Deixe o campo vazio para remover o limite.',
      path: 'settings', success: 'Limite de projetos atualizado.',
      fields: [field('Projetos por conta', limit)], submitLabel: 'Salvar',
      read() {
        const value = limit.value.trim();
        if (!value) return { projectLimit: null };
        const projectLimit = Number(value);
        if (!/^\d+$/.test(value) || !Number.isSafeInteger(projectLimit) || projectLimit < 1) {
          throw new Error('Informe um número inteiro positivo.');
        }
        return { projectLimit };
      },
    });
  }

  function setCloudSecret(item, title) {
    const value = input('password', { required: true, autocomplete: 'off', spellcheck: false });
    ownerForm({
      label: 'Definir segredo', explanation: 'Definir um novo valor para ' + title + '?',
      path: resource('secrets', item.name), success: 'Segredo atualizado.',
      fields: [field('Novo valor', value)], submitLabel: 'Salvar segredo',
      read: () => ({ value: value.value }), clear: () => { value.value = ''; }, privateView: true, bodyKey: true,
    });
  }

  function settings(data, signal) {
    const knownSecrets = new Map([
      ['identity', 'Automagik ID'], ['workspaceKeys', 'Chaves de workspace'], ['billing', 'Faturamento'],
    ]);
    const secrets = [...knownSecrets].filter(([key]) => typeof data.secretPresence?.[key] === 'boolean')
      .map(([key, label]) => [label, badge(data.secretPresence[key] ? 'configured' : 'missing')]);
    const limits = Number.isSafeInteger(data.projectLimit) || data.projectLimit === null
      ? facts([['Projetos por conta', data.projectLimit === null ? 'Sem limite' : decimal.format(data.projectLimit)]])
      : empty('Nenhum limite informado.');
    const rotate = button('Rotacionar chaves', () => confirmation('Rotacionar chaves de workspace',
      'A rotação invalida as chaves anteriores. Confirme para continuar.',
      'workspace-keys/rotate', 'Chaves de workspace rotacionadas.', true));
    return [
      panel('Limites globais', limits, wrap('div', 'actions', [
        button('Editar limite', () => editProjectLimit(data.projectLimit)),
      ])),
      panel('Segredos do sistema', table('Presença de segredos', ['Segredo', 'Estado'], secrets, 'Nenhum segredo informado.')),
      optionalSection('secrets', 'Gerenciar segredos da nuvem', signal, async (body) => {
        const items = await readItems('secrets', 'secrets', signal);
        if (signal.aborted) return;
        const rows = items.filter((item) => typeof item.name === 'string' && /^[A-Za-z0-9_-]+$/.test(item.name)).map((item) => {
          const title = item.name === 'tunnel_token' ? 'Token do túnel' : item.title ?? item.name;
          const configured = item.set === true || item.onNode === true;
          const status = item.restartUnclear === true ? 'Reinício ainda sem confirmação'
            : item.pendingRestart === true ? 'Reinício pendente'
              : item.needed === true ? 'Configuração necessária' : configured ? 'Configurado' : 'Ausente';
          const controls = [button(configured ? 'Substituir segredo' : 'Definir segredo', () => setCloudSecret(item, title))];
          if (item.pendingRestart === true) controls.push(button('Reiniciar túnel', () => ownerForm({
            label: 'Reiniciar túnel', explanation: 'Reiniciar o túnel para aplicar o novo segredo?',
            path: resource('secrets', item.name, 'restart'), success: 'Reinício do túnel solicitado.', privateView: true,
          })));
          return queueLine(title, status, controls);
        });
        body.replaceChildren(rows.length ? wrap('ul', 'health-list', rows) : empty('Nenhum segredo da nuvem disponível.'));
      }, true),
      panel('Chaves de workspace', wrap('div', 'actions', [rotate])),
    ];
  }

  modal.addEventListener('close', () => {
    if (!modal.open) modal.replaceChildren();
  });
  const chief = mountChiefOfStaff(document, {
    renderCard, request, authFailure, onOpen: () => closeDetails(false), onExecuted: () => void load(),
  });
  void authenticate();
}
