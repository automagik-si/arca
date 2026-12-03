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

const MAX_ELEMENTS = 64;
const MAX_DEPTH = 12;
const MAX_ITEMS = 20;

const cardCatalog = new Map([
  ['InstallProgressCard', { title: 'Install progress', fields: { progress: 'progress', status: 'text' } }],
  ['ApprovalCard', { title: 'Approval', fields: { action: 'text', status: 'text' } }],
  ['FamilyMenuCard', { title: 'Products', fields: { items: 'items' } }],
  ['ProjectStatsCard', { title: 'Project statistics', fields: { stats: 'stats' } }],
  ['ServiceActionCard', { title: 'Service action', fields: { service: 'text', action: 'text', status: 'text' } }],
  ['ChiefOfStaffProposalCard', { title: 'Chief of Staff proposal', fields: { proposal: 'text', status: 'text' } }],
  ['ErrorRecoveryCard', { title: 'Error recovery', fields: { error: 'text', recovery: 'text' } }],
  ['OpenProductCard', { title: 'Open product', fields: { product: 'text', label: 'text' } }],
]);

const summaryFields = { title: 'text', summary: 'text', description: 'text', message: 'text' };
const isRecord = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const isText = (value) => typeof value === 'string' && value.length <= 4000;
const isProgress = (value) => Number.isFinite(value) && value >= 0 && value <= 100;
const isList = (value, check) => Array.isArray(value) && value.length <= MAX_ITEMS && value.every(check);
const isStat = (value) => isRecord(value) && Object.keys(value).length === 2 &&
  isText(value.label) && (isText(value.value) || Number.isFinite(value.value));

const fieldValidators = {
  text: isText,
  progress: isProgress,
  items: (value) => isList(value, isText),
  stats: (value) => isList(value, isStat),
};

function validProps(props, fields) {
  return isRecord(props) && Object.entries(props).every(([key, value]) =>
    Object.hasOwn(fields, key) && fieldValidators[fields[key]](value),
  );
}

function cardNode(document, tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function fallbackCard(document, props) {
  const summary = isRecord(props) && ['summary', 'description', 'message', 'title']
    .map((key) => props[key])
    .find((value) => isText(value) && value.trim());
  return cardNode(document, 'p', 'arca-card arca-card-fallback', summary || 'Card unavailable.');
}

function appendCardField(document, card, key, kind, value) {
  if (kind === 'progress') {
    const meter = cardNode(document, 'progress', 'arca-card-progress');
    meter.max = 100;
    meter.value = value;
    meter.setAttribute('aria-label', 'Install progress');
    card.append(meter, cardNode(document, 'p', 'arca-card-detail', value + '%'));
  } else if (kind === 'items') {
    const list = cardNode(document, 'ul', 'arca-card-list');
    list.append(...value.map((item) => cardNode(document, 'li', '', item)));
    card.append(list);
  } else if (kind === 'stats') {
    const list = cardNode(document, 'dl', 'arca-card-stats');
    for (const { label, value: count } of value) {
      list.append(cardNode(document, 'dt', '', label), cardNode(document, 'dd', '', String(count)));
    }
    card.append(list);
  } else if (value) {
    card.append(cardNode(document, 'p', key === 'status' ? 'arca-card-status' : 'arca-card-detail', value));
  }
}

export function renderCard(document, spec) {
  if (!isRecord(spec) || !isText(spec.root) || !isRecord(spec.elements) ||
      Object.keys(spec.elements).length > MAX_ELEMENTS) {
    return fallbackCard(document);
  }

  const visited = new Set();
  function renderElement(id, depth) {
    if (depth > MAX_DEPTH || visited.has(id) || !Object.hasOwn(spec.elements, id)) {
      return fallbackCard(document);
    }
    visited.add(id);

    const element = spec.elements[id];
    const definition = isRecord(element) && cardCatalog.get(element.type);
    if (!definition || !Object.keys(element).every((key) => ['type', 'props', 'children'].includes(key)) ||
        !validProps(element.props, { ...summaryFields, ...definition.fields }) ||
        (Object.hasOwn(element, 'children') && !isList(element.children, isText))) {
      return fallbackCard(document, element?.props);
    }

    const { props } = element;
    const card = cardNode(document, 'article', 'arca-card');
    card.dataset.cardType = element.type;
    card.append(cardNode(document, 'h3', 'arca-card-title', props.title || definition.title));
    for (const key of ['summary', 'description', 'message']) {
      if (props[key]) card.append(cardNode(document, 'p', 'arca-card-detail', props[key]));
    }
    for (const [key, kind] of Object.entries(definition.fields)) {
      if (Object.hasOwn(props, key)) appendCardField(document, card, key, kind, props[key]);
    }
    for (const child of element.children ?? []) card.append(renderElement(child, depth + 1));
    return card;
  }

  return renderElement(spec.root, 0);
}

const ID_ORIGIN = 'https://id.automagik.si';
const PROJECT_KINDS = new Map([['cloud', 'Arca Cloud'], ['self-hosted', 'Nós vinculados']]);
const HEALTH_STATES = new Map([
  ['healthy', ['Tudo bem', 'ready']],
  ['attention', ['Precisa de atenção', 'attention']],
  ['offline', ['Fora do ar', 'offline']],
]);
const SERVICE_STATES = new Map([
  ['running', 'Em funcionamento'], ['starting', 'Iniciando'],
  ['stopped', 'Parado'], ['unavailable', 'Indisponível'],
]);
const RECEIPTS = new Map([
  ['approved', 'Aprovação registrada'],
  ['declined', 'Solicitação recusada'],
  ['expired', 'Esta aprovação expirou.'],
  ['decided', 'Esta solicitação já foi decidida.'],
]);
const dateFormat = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' });
const validId = (value) => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(value);
const list = (value) => Array.isArray(value) ? value : [];
const label = (value) => typeof value === 'string' ? value : '';
const timestamp = (value) => typeof value === 'string' ? Date.parse(value) : NaN;
const projectKey = ({ kind, id }) => kind + ':' + id;
const approvalPath = (id) => '/v1/approvals/' + id;

function approvalIdFromPath(path) {
  try {
    const id = decodeURIComponent(path.split('/')[2] ?? '');
    return /^\/ap\/[^/]+\/?$/.test(path) && validId(id) ? id : null;
  } catch {
    return null;
  }
}

function httpsUrl(value) {
  if (typeof value !== 'string' || !value.startsWith('https://') || /[\s\\\u0000-\u001f\u007f]/.test(value)) {
    return null;
  }
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password ? url : null;
  } catch {
    return null;
  }
}

function stepUpHref(value) {
  const url = httpsUrl(value);
  return url?.origin === ID_ORIGIN ? url.href : null;
}

function returnHref(value, id, origin) {
  const path = '/ap/' + id + '/return';
  if (value === path) return path;
  return value === origin + path && httpsUrl(value) ? value : null;
}

function validChange(change) {
  return typeof change?.label === 'string' &&
    (change.before === null || typeof change.before === 'string') &&
    (change.after === null || typeof change.after === 'string');
}

function validApproval(value, id) {
  return value?.id === id && typeof value.kind === 'string' && typeof value.summary === 'string' &&
    value.kind.length <= 4000 && value.summary.length <= 4000 &&
    Array.isArray(value.changes) && value.changes.every(validChange) &&
    typeof value.destructive === 'boolean' && typeof value.stepUpRequired === 'boolean' &&
    Number.isFinite(timestamp(value.expiresAt)) &&
    ['pending', 'approved', 'declined', 'expired'].includes(value.status);
}

function mountCanvas(document, { installTheme, renderCard }) {
  const view = document.defaultView;
  const byId = (id) => document.getElementById(id);
  const node = (tag, className, text) => {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
  };
  const button = (text, primary = false) => {
    const element = node('button', primary ? 'arca-button arca-button-primary' : 'arca-button', text);
    element.type = 'button';
    return element;
  };
  const link = (href, text, className) => {
    const element = node('a', className, text);
    element.href = href;
    element.rel = 'noreferrer';
    return element;
  };
  const render = (type, props) => renderCard(document, {
    root: 'card', elements: { card: { type, props } },
  });
  const request = (path, options) => view.fetch(path, {
    mode: 'same-origin', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
    ...options,
  });
  const readApproval = async (response, id) => {
    const data = await response.json().catch(() => null);
    return validApproval(data, id) ? data : null;
  };

  installTheme(document.documentElement, byId('theme-toggle'));

  function showChanges(changes, pending) {
    const section = node('div', 'change-list');
    section.append(node('h4', '', pending ? 'O que vai mudar' : 'Alterações solicitadas'));
    const rows = node('ul');
    for (const change of changes) {
      const row = node('li');
      const comparison = node('dl');
      const before = node('dd');
      const after = node('dd');
      before.append(node('del', '', change.before === '' ? 'Em branco' : change.before ?? 'Sem valor'));
      after.append(node('ins', '', change.after === '' ? 'Em branco' : change.after ?? 'Sem valor'));
      comparison.append(node('dt', '', 'Antes'), before, node('dt', '', 'Depois'), after);
      row.append(node('strong', '', change.label), comparison);
      rows.append(row);
    }
    if (rows.childElementCount) section.append(rows);
    else section.append(node('p', 'arca-muted', 'Nenhuma alteração detalhada.'));
    return section;
  }

  function approvalView(id, host, { dedicated = false, onDecision = () => {} } = {}) {
    let card;
    let terminalStatus;
    let localExpired = false;
    let error = '';
    let load;
    let deciding = false;
    let refreshWhenDone = false;
    let handledHere = false;
    let removed = false;
    let actions;
    let countdown;
    let receipt;
    let feedback;
    let controls = [];

    function tick() {
      if (!countdown || removed) return;
      const remaining = Date.parse(card.expiresAt) - Date.now();
      if (remaining <= 0) {
        if (!deciding) {
          localExpired = true;
          renderApproval();
        }
        return;
      }
      const seconds = Math.ceil(remaining / 1000);
      const minutes = Math.floor(seconds / 60);
      const text = 'Expira em ' + minutes + ':' + String(seconds % 60).padStart(2, '0');
      if (countdown.textContent !== text) countdown.textContent = text;
    }

    function renderApproval() {
      actions = countdown = receipt = feedback = null;
      controls = [];
      const status = terminalStatus ?? (localExpired ? 'expired' : card?.status);
      if (!status) {
        const loading = node('div', 'arca-card');
        const message = error || 'Carregando aprovação…';
        const statusLine = node('p', error ? 'arca-error' : 'arca-muted', message);
        statusLine.setAttribute('role', 'status');
        loading.append(statusLine);
        if (error) {
          const retry = button('Tentar novamente');
          retry.addEventListener('click', refresh);
          loading.append(retry);
        }
        host.replaceChildren(loading);
        return;
      }

      const article = render('ApprovalCard', {
        title: card?.kind || 'Solicitação de aprovação',
        summary: card?.summary ?? '',
      });
      article.classList.add('approval-card');
      article.dataset.status = status;
      const requiresStepUp = card?.destructive || card?.stepUpRequired;
      if (card?.destructive) article.dataset.tier = 'danger';
      else if (requiresStepUp) article.dataset.tier = 'step-up';
      if (status === 'pending') {
        article.prepend(node('span', 'arca-pill approval-badge',
          card.destructive ? 'Ação destrutiva' : requiresStepUp ? 'Confirmação extra' : 'Aprovação pendente'));
        if (requiresStepUp) {
          const banner = card.destructive
            ? 'Esta ação pode remover dados. Confirme com sua chave de acesso no Automagik ID.'
            : 'Sua sessão precisa ser confirmada. Use sua chave de acesso no Automagik ID.';
          article.append(node('p', 'approval-banner', banner));
        }
      }
      if (card) article.append(showChanges(card.changes, status === 'pending'));

      if (status === 'pending') {
        actions = node('div', 'approval-actions');
        if (requiresStepUp) {
          const href = stepUpHref(card.stepUpUrl);
          if (href) {
            controls.push(link(href, 'Confirmar com chave de acesso', 'arca-button arca-button-primary'));
          } else {
            article.append(node('p', 'arca-error', 'O link de confirmação está indisponível.'));
          }
        } else {
          const approve = button('Aprovar', true);
          approve.addEventListener('click', () => decide('approve', approve));
          controls.push(approve);
        }
        const decline = button('Recusar');
        decline.addEventListener('click', () => decide('decline', decline));
        controls.push(decline);
        actions.append(...controls);
        feedback = node('p', 'arca-error', error);
        feedback.setAttribute('role', 'status');
        countdown = node('p', 'approval-countdown');
        countdown.setAttribute('role', 'timer');
        article.append(actions, feedback, countdown);
        if (Number.isFinite(timestamp(card.reaskedAt))) {
          article.append(node('p', 'arca-muted', 'Sua decisão foi solicitada novamente.'));
        }
      } else {
        receipt = node('p', 'approval-receipt', RECEIPTS.get(status));
        receipt.setAttribute('role', 'status');
        receipt.tabIndex = -1;
        article.append(receipt);
      }

      const target = dedicated && returnHref(card?.returnTarget, id, view.location.origin);
      if (target) article.append(link(target, 'Voltar ao WhatsApp', 'arca-button arca-button-quiet return-link'));
      host.replaceChildren(article);
      tick();
    }

    async function refresh() {
      if (removed) return;
      if (deciding) {
        refreshWhenDone = true;
        return;
      }
      load?.abort();
      const current = new AbortController();
      load = current;
      try {
        const response = await request(approvalPath(id), { signal: current.signal });
        const next = await readApproval(response, id);
        if (current.signal.aborted) return;
        if (response.status === 410) {
          card = next ?? card;
          terminalStatus = 'expired';
        } else if (response.ok && next) {
          // A terminal decision cannot be replaced by an older pending snapshot.
          if (terminalStatus && next.status === 'pending') return;
          if (!error && JSON.stringify(next) === JSON.stringify(card)) return;
          terminalStatus = next.status === 'pending' ? undefined : next.status;
          localExpired = false;
          card = next;
        } else {
          throw new Error('Approval unavailable');
        }
        error = '';
      } catch {
        if (current.signal.aborted) return;
        // Do not leave decision controls enabled after an unsuccessful read.
        if (!terminalStatus) card = undefined;
        localExpired = false;
        error = 'Não foi possível carregar esta aprovação.';
      }
      renderApproval();
    }

    async function decide(decision, trigger) {
      if (deciding || terminalStatus || card?.status !== 'pending' ||
          (decision === 'approve' && (card.destructive || card.stepUpRequired))) return;
      if (Date.parse(card.expiresAt) <= Date.now()) {
        tick();
        return;
      }

      deciding = true;
      load?.abort();
      error = '';
      actions.inert = true;
      for (const control of controls) {
        if (control.tagName === 'BUTTON') control.disabled = true;
      }
      feedback.textContent = '';
      try {
        const response = await request(approvalPath(id) + '/decide', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ decision }),
        });
        const next = await readApproval(response, id);
        if (removed) return;
        if (response.status === 409) {
          if (next && next.status !== 'pending') card = next;
          terminalStatus = next && next.status !== 'pending' ? next.status : 'decided';
        } else if (response.status === 410) {
          card = next ?? card;
          terminalStatus = 'expired';
        } else if (response.ok && next && next.status !== 'pending') {
          card = next;
          terminalStatus = next.status;
        } else {
          throw new Error('Decision unavailable');
        }
        handledHere = true;
        renderApproval();
        receipt.focus();
        onDecision();
      } catch {
        if (removed) return;
        error = 'Não foi possível registrar sua decisão. Tente novamente.';
        feedback.textContent = error;
        actions.inert = false;
        for (const control of controls) {
          if (control.tagName === 'BUTTON') control.disabled = false;
        }
        if (document.activeElement === document.body) trigger.focus();
      } finally {
        deciding = false;
        tick();
        if (refreshWhenDone) {
          refreshWhenDone = false;
          refresh();
        }
      }
    }

    renderApproval();
    return {
      refresh, tick,
      retain: () => deciding || handledHere,
      remove() {
        removed = true;
        load?.abort();
        host.remove();
      },
    };
  }

  function subscribe(path, listeners) {
    const stream = new view.EventSource(path);
    for (const [name, callback] of Object.entries(listeners)) {
      stream.addEventListener(name, (event) => {
        if (name === 'open') {
          callback();
          return;
        }
        let data;
        try {
          data = JSON.parse(event.data);
        } catch {
          return;
        }
        callback(data);
      });
    }
  }

  if (view.location.pathname.startsWith('/ap/') || view.location.pathname === '/ap') {
    document.title = 'Arca · Revisar aprovação';
    byId('approval-target').hidden = false;
    const id = approvalIdFromPath(view.location.pathname);
    if (!id) {
      byId('target-card').append(node('p', 'arca-card arca-error', 'O link de aprovação é inválido.'));
      return;
    }
    const approval = approvalView(id, byId('target-card'), { dedicated: true });
    approval.refresh();
    subscribe('/v1/canvas/events?approvalId=' + id, {
      open: approval.refresh,
      approval: (event) => { if (event?.id === id) approval.refresh(); },
    });
    view.setInterval(approval.tick, 250);
    return;
  }

  const workspace = byId('workspace');
  const switcher = byId('project-switcher');
  const canvasToggle = byId('canvas-toggle');
  const expand = byId('expand-canvas');
  const approvalToggle = byId('approvals-toggle');
  const approvals = new Map();
  let projects = new Map();
  let selected;
  let requestedProject;
  let optionsHash = '';
  let loaded = false;
  let aggregateError = false;
  let aggregateLoad;

  function setMode(mode) {
    const hasProjects = projects.size > 0;
    if (!hasProjects) mode = 'closed';
    workspace.dataset.mode = mode;
    byId('project-controls').hidden = !hasProjects;
    byId('arrival').hidden = !aggregateError && hasProjects;
    byId('retry-aggregate').hidden = !aggregateError;
    byId('arrival-message').textContent = aggregateError ? 'Não foi possível atualizar seus projetos e aprovações.'
      : loaded ? 'Nenhum projeto ou nó vinculado.' : 'Carregando seus projetos e aprovações…';
    approvalToggle.hidden = !hasProjects && !approvals.size;
    byId('approvals').hidden = mode === 'fullscreen' || (!hasProjects && !approvals.size);
    byId('approvals-empty').hidden = approvals.size > 0;
    byId('canvas').hidden = mode === 'closed';
    canvasToggle.textContent = mode === 'closed' ? 'Abrir Canvas' : 'Fechar Canvas';
    canvasToggle.setAttribute('aria-expanded', String(mode !== 'closed'));
    expand.textContent = mode === 'fullscreen' ? 'Voltar à gaveta' : 'Tela inteira';
    expand.setAttribute('aria-pressed', String(mode === 'fullscreen'));
  }

  function renderProject() {
    const project = projects.get(selected);
    if (!project) return;
    const health = HEALTH_STATES.get(project.health?.status) ?? ['Status indisponível', 'offline'];
    const healthBadge = byId('health-state');
    healthBadge.textContent = health[0];
    healthBadge.dataset.state = health[1];
    byId('health-summary').textContent = label(project.health?.summary);
    byId('project-title').textContent = project.name;
    byId('project-kind').textContent = project.kind === 'cloud' ? 'Arca Cloud' : 'Nó vinculado';

    const metrics = list(project.metrics)
      .filter((metric) => typeof metric?.label === 'string' &&
        (typeof metric.value === 'string' || Number.isFinite(metric.value)))
      .slice(0, 20)
      .map(({ label, value }) => ({ label, value }));
    byId('resources').replaceChildren(render('ProjectStatsCard', {
      title: 'Uso de recursos',
      ...(metrics.length ? { stats: metrics } : { summary: 'Sem medições disponíveis.' }),
    }));

    const services = list(project.services).filter((service) => typeof service?.name === 'string');
    byId('services').replaceChildren(...services.map((service) => {
      const card = render('ServiceActionCard', {
        title: service.name, summary: label(service.detail),
        status: SERVICE_STATES.get(service.status) ?? 'Status indisponível',
      });
      if (SERVICE_STATES.has(service.status)) card.dataset.state = service.status;
      return card;
    }));
    if (!services.length) byId('services').append(node('p', 'arca-card arca-muted', 'Nenhum serviço listado.'));

    const activity = node('ol');
    for (const action of list(project.recentActions)) {
      if (typeof action?.summary !== 'string') continue;
      const item = node('li');
      item.append(node('p', '', action.summary));
      const time = timestamp(action.occurredAt);
      if (Number.isFinite(time)) {
        const date = node('time', '', dateFormat.format(time));
        date.dateTime = new Date(time).toISOString();
        item.append(date);
      }
      activity.append(item);
    }
    byId('activity').replaceChildren(activity.childElementCount
      ? activity : node('p', 'arca-muted', 'Nenhuma ação registrada.'));
  }

  function selectProject(key) {
    selected = key;
    switcher.value = key ?? '';
    renderProject();
  }

  function renderSwitcher() {
    const entries = [...projects].map(([key, { name }]) => [key, name]);
    const hash = JSON.stringify(entries);
    if (hash === optionsHash) return;
    optionsHash = hash;
    const groups = [];
    for (const [kind, title] of PROJECT_KINDS) {
      const group = node('optgroup');
      group.label = title;
      for (const [key, { name, kind: projectKind }] of projects) {
        if (kind !== projectKind) continue;
        const option = node('option', '', name);
        option.value = key;
        group.append(option);
      }
      if (group.childElementCount) groups.push(group);
    }
    switcher.replaceChildren(...groups);
  }

  function syncApprovals(ids) {
    for (const [id, approval] of approvals) {
      if (!ids.has(id) && !approval.retain()) {
        approval.remove();
        approvals.delete(id);
      }
    }
    for (const id of ids) {
      if (approvals.has(id)) continue;
      const host = node('div');
      byId('approval-list').append(host);
      const approval = approvalView(id, host, { onDecision: refreshAggregate });
      approvals.set(id, approval);
      approval.refresh();
    }
  }

  async function refreshAggregate() {
    aggregateLoad?.abort();
    const current = new AbortController();
    aggregateLoad = current;
    try {
      const response = await request('/v1/canvas/aggregate', { signal: current.signal });
      if (!response.ok) throw new Error('Canvas unavailable');
      const data = await response.json();
      if (current.signal.aborted) return;
      if (typeof data?.hasProjects !== 'boolean') throw new Error('Invalid Canvas snapshot');
      const next = new Map();
      if (data.hasProjects) {
        for (const project of list(data.projects)) {
          if (PROJECT_KINDS.has(project?.kind) && validId(project.id) && typeof project.name === 'string') {
            next.set(projectKey(project), project);
          }
        }
        if (!next.size) throw new Error('No projects in Canvas snapshot');
      }
      projects = next;
      renderSwitcher();
      selectProject([requestedProject, selected].find((key) => projects.has(key)) ?? projects.keys().next().value);
      requestedProject = undefined;
      const pendingCount = Number.isSafeInteger(data.pendingApprovalCount) && data.pendingApprovalCount >= 0
        ? data.pendingApprovalCount : 0;
      byId('approval-count').textContent = String(pendingCount);
      syncApprovals(new Set(list(data.approvalIds).filter(validId)));
      loaded = true;
      aggregateError = false;
    } catch {
      if (current.signal.aborted) return;
      aggregateError = true;
    }
    setMode(workspace.dataset.mode);
  }

  switcher.addEventListener('change', () => {
    requestedProject = undefined;
    selectProject(switcher.value);
  });
  canvasToggle.addEventListener('click', () => {
    setMode(workspace.dataset.mode === 'closed' ? 'drawer' : 'closed');
  });
  expand.addEventListener('click', () => {
    setMode(workspace.dataset.mode === 'fullscreen' ? 'drawer' : 'fullscreen');
  });
  approvalToggle.addEventListener('click', () => {
    setMode('closed');
    byId('approvals-title').focus();
  });
  workspace.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape' || workspace.dataset.mode === 'closed') return;
    if (workspace.dataset.mode === 'fullscreen') {
      setMode('drawer');
      expand.focus();
    } else {
      setMode('closed');
      canvasToggle.focus();
    }
  });
  byId('retry-aggregate').addEventListener('click', refreshAggregate);
  workspace.hidden = false;
  refreshAggregate();
  subscribe('/v1/canvas/events', {
    open() {
      refreshAggregate();
      for (const approval of approvals.values()) approval.refresh();
    },
    aggregate: refreshAggregate,
    approval(event) {
      approvals.get(event?.id)?.refresh();
      refreshAggregate();
    },
    'active-project'(event) {
      if (!PROJECT_KINDS.has(event?.kind) || !validId(event.id)) return;
      const key = projectKey(event);
      if (projects.has(key)) {
        requestedProject = undefined;
        selectProject(key);
      } else {
        requestedProject = key;
      }
    },
  });
  view.setInterval(() => {
    for (const approval of approvals.values()) approval.tick();
  }, 250);
}

mountCanvas(document, { installTheme, renderCard });
