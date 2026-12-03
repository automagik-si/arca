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

const approvalReceipts = new Map([
  ['approved', 'Aprovação registrada.'],
  ['declined', 'Solicitação recusada.'],
  ['expired', 'Esta aprovação expirou.'],
  ['decided', 'Esta solicitação já foi decidida.'],
]);

function focusedApprovalId(pathname) {
  const match = /^\/ap\/([^/]+)\/?$/.exec(pathname);
  if (!match) return null;
  try {
    const id = decodeURIComponent(match[1]);
    return /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(id) ? id : null;
  } catch {
    return null;
  }
}

const approvalText = (value) => typeof value === 'string' && value.length <= 4000;
const approvalTime = (value) => typeof value === 'string' ? Date.parse(value) : NaN;

function validFocusedApproval(card, id) {
  return card?.id === id && approvalText(card.kind) && card.kind.trim() && approvalText(card.summary) &&
    typeof card.destructive === 'boolean' && typeof card.stepUpRequired === 'boolean' &&
    Number.isFinite(approvalTime(card.expiresAt)) &&
    ['pending', 'approved', 'declined', 'expired'].includes(card.status) &&
    Array.isArray(card.changes) && card.changes.every((change) =>
      approvalText(change?.label) && (change.before === null || approvalText(change.before)) &&
      (change.after === null || approvalText(change.after)));
}

function mountApproval(document, { installTheme }) {
  const view = document.defaultView;
  const id = focusedApprovalId(view.location.pathname);
  const byId = (name) => document.getElementById(name);
  const article = document.querySelector('.approval-card');
  const feedback = byId('approval-feedback');
  const actions = byId('approval-actions');
  const timer = byId('approval-timer');
  const identity = byId('approval-identity');
  const returnLink = byId('whatsapp-return');
  const retry = byId('approval-retry');
  const signIn = byId('approval-sign-in');
  const approve = byId('approve');
  const decline = byId('decline');
  const decisionKeys = new Map();
  let card;
  let state;
  let busy = false;
  let countdown;

  installTheme(document.documentElement);

  function say(message, error = false) {
    feedback.classList.toggle('arca-error', error);
    feedback.textContent = message;
  }

  function setLink(element, href) {
    if (href) element.href = href;
    else element.removeAttribute('href');
    element.hidden = !href;
  }

  function textNode(tag, text) {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
  }

  function showDiff(changes, pending) {
    byId('approval-diff').hidden = !changes.length;
    byId('diff-title').textContent = pending ? 'O que vai mudar' : 'Alterações solicitadas';
    byId('diff-rows').replaceChildren(...changes.map(({ label, before, after }) => {
      const row = document.createElement('section');
      const values = document.createElement('dl');
      for (const [caption, tag, value] of [['Antes', 'del', before], ['Depois', 'ins', after]]) {
        const column = document.createElement('div');
        const entry = document.createElement('dd');
        entry.append(textNode(tag, value === '' ? 'Em branco' : value ?? 'Sem valor'));
        column.append(textNode('dt', caption), entry);
        values.append(column);
      }
      row.append(textNode('h3', label), values);
      return row;
    }));
  }

  function show(next, status = next?.status) {
    clearInterval(countdown);
    card = next;
    state = status;
    article.dataset.status = status ?? '';
    const pending = status === 'pending';
    const guarded = pending && (card.destructive || card.stepUpRequired);
    if (guarded) article.dataset.tier = card.destructive ? 'danger' : 'step-up';
    else delete article.dataset.tier;

    const badge = byId('approval-badge');
    badge.hidden = !pending;
    badge.textContent = guarded ? (card.destructive ? 'Ação destrutiva' : 'Confirmação de sessão')
      : 'Aprovação pendente';
    byId('approval-title').textContent = card?.kind ?? 'Revisar aprovação';
    const summary = byId('approval-summary');
    summary.textContent = card?.summary ?? '';
    summary.hidden = !summary.textContent;
    showDiff(card?.changes ?? [], pending);

    const warning = byId('approval-warning');
    const stepUp = guarded && trustedHttpsHref(card.stepUpUrl, AUTOMAGIK_ID_ORIGIN);
    warning.hidden = !guarded;
    warning.textContent = !guarded ? '' : card.destructive
      ? 'Esta ação pode remover dados. Confirme com sua chave de acesso no Automagik ID.'
      : 'Sua sessão precisa ser confirmada com sua chave de acesso no Automagik ID.';
    identity.textContent = card?.destructive ? 'Confirmar exclusão com Automagik ID' : 'Confirmar com Automagik ID';
    setLink(identity, stepUp);
    setLink(signIn, null);
    setLink(returnLink, approvalReceipts.has(status) && trustedHttpsHref(card?.returnTarget, 'https://wa.me'));
    actions.hidden = !pending;
    approve.hidden = guarded;
    timer.hidden = !pending;
    retry.hidden = true;
    say(approvalReceipts.get(status) ?? '');
    if (pending) {
      if (guarded && !stepUp) say('O link de confirmação está indisponível.', true);
      else if (Number.isFinite(approvalTime(card.reaskedAt))) say('Sua decisão foi solicitada novamente.');
      countdown = view.setInterval(tick, 1000);
      tick();
    }
  }

  function tick() {
    const seconds = Math.ceil((approvalTime(card.expiresAt) - Date.now()) / 1000);
    if (seconds <= 0 && !busy) {
      show(card, 'expired');
    } else {
      timer.textContent = 'Expira em ' + Math.floor(Math.max(0, seconds) / 60) + ':' +
        String(Math.max(0, seconds) % 60).padStart(2, '0');
    }
  }

  async function read(path, options) {
    const response = await view.fetch(path, {
      credentials: 'same-origin', mode: 'same-origin', cache: 'no-store', redirect: 'error',
      ...options,
    });
    const payload = await response.json().catch(() => null);
    return { response, next: validFocusedApproval(payload, id) ? payload : null, error: payload?.error };
  }

  async function load() {
    if (busy) return;
    busy = true;
    show();
    say('Carregando aprovação…');
    try {
      const { response, next, error } = await read('/v1/approvals/' + id);
      if (response.status === 410) show(next, 'expired');
      else if (response.ok && next) show(next);
      else if (response.status === 401) {
        setLink(signIn, trustedHttpsHref(error?.signInUrl, AUTOMAGIK_ID_ORIGIN));
        say('Entre com sua conta para acessar esta aprovação.');
        retry.hidden = !signIn.hidden;
      } else if (response.status === 404 || response.status === 403) {
        say('Esta aprovação está indisponível.', true);
      } else {
        throw new Error('Invalid approval response');
      }
    } catch {
      say('Não foi possível carregar esta aprovação.', true);
      retry.hidden = false;
    } finally {
      busy = false;
      if (state === 'pending') tick();
    }
  }

  async function decide(decision) {
    if (busy || state !== 'pending' ||
        (decision === 'approve' && (card.destructive || card.stepUpRequired))) return;
    if (approvalTime(card.expiresAt) <= Date.now()) return tick();
    busy = approve.disabled = decline.disabled = actions.inert = true;
    say('Registrando sua decisão…');
    let refresh = false;
    try {
      if (!decisionKeys.has(decision)) decisionKeys.set(decision, view.crypto.randomUUID());
      const { response, next } = await read('/ap/' + id + '/decide', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': decisionKeys.get(decision) },
        body: JSON.stringify({ decision }),
      });
      const terminal = next && approvalReceipts.has(next.status) ? next : null;
      if (response.status === 410) show(next ?? card, 'expired');
      else if (response.status === 409) show(terminal ?? card, terminal?.status ?? 'decided');
      else if (response.ok && terminal) show(terminal);
      else if (response.status === 401 || response.status === 403) refresh = true;
      else {
        throw new Error('Invalid decision response');
      }
      if (!refresh) feedback.focus();
    } catch {
      say('Não foi possível registrar sua decisão. Tente novamente.', true);
      feedback.focus();
    } finally {
      busy = approve.disabled = decline.disabled = actions.inert = false;
      if (refresh) void load();
      else if (state === 'pending') tick();
    }
  }

  if (!id) {
    say('O link de aprovação é inválido.', true);
    return;
  }
  approve.addEventListener('click', () => void decide('approve'));
  decline.addEventListener('click', () => void decide('decline'));
  retry.addEventListener('click', load);
  identity.addEventListener('click', (event) => {
    if (approvalTime(card.expiresAt) <= Date.now()) {
      event.preventDefault();
      tick();
    }
  });
  view.addEventListener('pageshow', (event) => { if (event.persisted) void load(); });
  void load();
}

mountApproval(document, { installTheme });
