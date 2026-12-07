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
const TOKEN = /^[A-Za-z0-9_-]{1,128}$/;
const LINE_LIMIT = 16_384;
const EVENT_LIMIT = 65_536;
const STREAM_LIMIT = 4 * 1024 * 1024;
const AUDIO_LIMIT = 512 * 1024;
const CARD_TITLES = new Map([
  ['FamilyMenuCard', 'Família Automagik'],
  ['InstallProgressCard', 'Instalação do Automagik'],
  ['ErrorRecoveryCard', 'Instalação pausada'],
  ['OpenProductCard', 'Seu Automagik está no ar'],
]);
const FAMILY = new Map([
  ['Automagik', 'automagik'], ['Omni', 'omni'], ['Mykes', 'mykes'], ['Lembr', 'lembr'],
]);
const STAGES = ['Preparando seu espaço', 'Montando seu Automagik', 'Ligando sua conta', 'Teste final'];

function safeHttps(value, origin) {
  if (typeof value !== 'string' || value.length > 2048 || !/^https:\/\/[^/\\\s]/i.test(value)) return null;
  if (/[\s\\\u0000-\u001f\u007f]/u.test(value)) return null;
  try {
    const url = new URL(value);
    if (url.protocol === 'https:' && !url.username && !url.password && (!origin || url.origin === origin)) {
      return url.href;
    }
  } catch {
    // Invalid destinations never become links.
  }
  return null;
}

function isToken(value) {
  return typeof value === 'string' && TOKEN.test(value);
}

function isLabel(value, limit = 160) {
  return typeof value === 'string' && value.length <= limit && Boolean(value.trim());
}

async function jsonRequest(path, signal, body, idempotencyKey) {
  const headers = { Accept: 'application/json' };
  const options = {
    headers, credentials: 'same-origin', redirect: 'error', cache: 'no-store',
    signal: AbortSignal.any([signal, AbortSignal.timeout(30_000)]),
  };
  if (body !== undefined) {
    options.method = 'POST';
    options.body = JSON.stringify(body);
    headers['Content-Type'] = 'application/json';
  }
  if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey;
  const response = await fetch(path, options);
  if (!response.ok) throw Object.assign(new Error('API request failed'), { status: response.status });
  return response.json();
}

// The callback returns true for a terminal event. Early exits cancel the reader
// even when the server leaves the HTTP connection open.
async function readEvents(path, signal, onEvent) {
  const idle = new AbortController();
  const streamSignal = AbortSignal.any([signal, idle.signal]);
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let reader;
  let timer;
  let bytes = 0;
  let line = '';
  let skipLF = false;
  let name = '';
  let data = '';
  const mayRead = () => {
    clearTimeout(timer);
    timer = setTimeout(() => idle.abort(), 45_000);
  };

  function acceptLine(value) {
    if (value === '') {
      const event = name || 'message';
      const payload = data;
      name = '';
      data = '';
      return payload !== '' && onEvent(event, JSON.parse(payload.slice(0, -1)));
    }
    const colon = value.indexOf(':');
    const field = colon === -1 ? value : value.slice(0, colon);
    const content = colon === -1 ? '' : value.slice(colon + 1).replace(/^ /, '');
    if (field === 'event') name = content;
    if (field === 'data') {
      if (data.length + content.length + 1 > EVENT_LIMIT) throw new Error('SSE event limit');
      data += content + '\n';
    }
    return false;
  }

  function acceptChunk(chunk) {
    const endings = /[\r\n]/g;
    let start = 0;
    if (chunk && skipLF) {
      if (chunk.startsWith('\n')) start = 1;
      skipLF = false;
    }
    endings.lastIndex = start;
    for (const match of chunk.matchAll(endings)) {
      if (match.index < start) continue;
      if (line.length + match.index - start > LINE_LIMIT) throw new Error('SSE line limit');
      if (acceptLine(line + chunk.slice(start, match.index))) return true;
      line = '';
      start = match.index + 1;
      if (match[0] === '\r') {
        if (chunk[start] === '\n') start++;
        else if (start === chunk.length) skipLF = true;
      }
    }
    if (line.length + chunk.length - start > LINE_LIMIT) throw new Error('SSE line limit');
    line += chunk.slice(start);
    return false;
  }

  try {
    mayRead();
    const response = await fetch(path, {
      headers: { Accept: 'text/event-stream' }, credentials: 'same-origin', redirect: 'error',
      cache: 'no-store', signal: streamSignal,
    });
    const mediaType = response.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase();
    if (!response.ok || mediaType !== 'text/event-stream' || !response.body) {
      throw new Error('SSE response unavailable');
    }
    reader = response.body.getReader();
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        if (acceptChunk(decoder.decode())) return;
        throw new Error('SSE closed before terminal event');
      }
      mayRead();
      bytes += value.byteLength;
      if (bytes > STREAM_LIMIT) throw new Error('SSE stream limit');
      if (acceptChunk(decoder.decode(value, { stream: true }))) return;
    }
  } finally {
    clearTimeout(timer);
    if (reader) {
      // Cancellation can reject if the signal already closed the transport.
      await reader.cancel().catch(() => {});
      reader.releaseLock();
    }
  }
}

function mountInvitee(document) {
  const view = document.defaultView;
  const byId = (id) => document.getElementById(id);
  const lifetime = new AbortController();
  const signal = lifetime.signal;
  const motion = view.matchMedia('(prefers-reduced-motion: reduce)');
  const query = new URLSearchParams(view.location.search);
  const inviteCode = query.get('code');
  const conversation = byId('conversation');
  const thread = byId('thread');
  const messageInput = byId('message');
  const identityError = byId('identity-error');
  const identityStatus = byId('identity-status');
  const chatStatus = byId('chat-status');
  const chatError = byId('chat-error');
  const notified = new Set();
  const notifying = new Set();
  // A retry resends the same turnId, so the Doctor treats it as the same turn.
  // Views without randomUUID still have getRandomValues: 16 bytes as 32 hex digits.
  const newTurnId = () => 'turn-' + (typeof view.crypto?.randomUUID === 'function'
    ? view.crypto.randomUUID()
    : Array.from(view.crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, '0')).join(''));
  let invite;
  let challengeId;
  let familyCard;
  let startTurn;
  // What a failed opening turn already drew; its replay starts at cursor 0, so it is cleared first.
  let partialTurn = [];
  let doctorPending = false;
  let deployBusy = false;
  let projectId;
  let deployId;
  let failedDeployId;
  let projectKey;
  let deployKey;
  let deployCard;
  let recording;
  let audio;
  let askingForMic = false;

  installTheme(document.documentElement, byId('theme-toggle'));

  function node(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
  }

  function button(label, onClick, primary = false) {
    const element = node('button', 'arca-button arca-button-small', label);
    element.type = 'button';
    if (primary) element.classList.add('arca-button-primary');
    element.addEventListener('click', onClick, { signal });
    return element;
  }

  function scrollThread() {
    thread.scrollTop = thread.scrollHeight;
  }

  function show(id) {
    for (const name of ['arrival', 'identity', 'chat']) byId(name).hidden = name !== id;
    byId(id).querySelector('h1').focus({ preventScroll: true });
  }

  function inviteIssue(status) {
    const issues = {
      404: ['Convite inválido', 'Confira o link ou peça um novo convite a quem te chamou.'],
      409: ['Convite já usado', 'Peça um novo link a quem te convidou para o Arca.'],
      410: ['Este convite expirou', 'Peça um novo link a quem te convidou para o Arca.'],
    };
    const issue = issues[status];
    byId('arrival-title').textContent = issue?.[0] ?? 'Não consegui abrir seu convite';
    byId('arrival-detail').textContent = issue?.[1] ?? 'Tente abrir o convite novamente.';
    byId('reload-invite').hidden = Boolean(issue);
    byId('arrival-card').hidden = true;
    byId('invite-byline').hidden = true;
    show('arrival');
  }

  async function loadInvite() {
    byId('reload-invite').hidden = true;
    if (!isToken(inviteCode)) return inviteIssue(404);
    try {
      const result = await jsonRequest('/v1/invites/' + inviteCode, signal);
      if (result?.status !== 'valid' || !isLabel(result.inviterName) || !isLabel(result.inviteeName) ||
          !isLabel(result.creditSummary, 240)) throw new Error('Invalid invite response');
      invite = result;
      byId('invite-byline').textContent = 'Convite de ' + invite.inviterName;
      byId('invite-byline').hidden = false;
      byId('arrival-title').textContent = 'Oi, ' + invite.inviteeName + '! Boas-vindas ao Arca.';
      byId('arrival-detail').textContent = 'Eu sou o Doctor. Posso te ajudar a escolher e instalar seu primeiro produto.';
      byId('credit').textContent = invite.creditSummary;
      byId('arrival-card').hidden = false;
      if (query.get('identity') === 'return') await checkWelcome();
      else show('arrival');
    } catch (error) {
      if (!signal.aborted) inviteIssue(error.status);
    }
  }

  function identityPanel(panel) {
    for (const name of ['identity-actions', 'phone-form', 'otp-form']) byId(name).hidden = name !== panel;
    byId('otp').value = '';
    if (panel !== 'otp-form') challengeId = undefined;
    if (panel === 'phone-form') byId('phone').focus();
    if (panel === 'otp-form') byId('otp').focus();
  }

  async function checkWelcome(afterOtp = false) {
    show('identity');
    byId('identity-name').textContent = 'Entrar como ' + invite.inviteeName;
    byId('retry-session').hidden = true;
    identityError.textContent = '';
    identityStatus.textContent = 'Verificando sua conta…';
    identityPanel('');
    const passkey = byId('passkey');
    passkey.removeAttribute('href');
    passkey.hidden = true;
    try {
      const welcome = await jsonRequest('/v1/welcome?code=' + inviteCode, signal);
      if (welcome?.authenticated === true) {
        identityStatus.textContent = '';
        byId('phone').value = '';
        openChat(welcome);
        return;
      }
      if (welcome?.authenticated !== false) throw new Error('Invalid session response');
      identityStatus.textContent = 'Uma conta para toda a família Automagik.';
      const url = safeHttps(welcome.signInUrl, ID_ORIGIN);
      if (url) {
        passkey.href = url;
        passkey.rel = 'noreferrer';
        passkey.hidden = false;
      } else {
        identityError.textContent = 'A entrada por digital está indisponível. Você pode usar o WhatsApp.';
      }
      if (afterOtp) identityError.textContent = 'Ainda não consegui reconhecer sua conta. Tente novamente.';
      identityPanel('identity-actions');
    } catch (error) {
      if (signal.aborted) return;
      if ([404, 409, 410].includes(error.status)) return inviteIssue(error.status);
      identityStatus.textContent = '';
      identityError.textContent = 'Não consegui verificar sua conta agora.';
      byId('retry-session').hidden = false;
    }
  }

  async function whatsapp(event, step) {
    event.preventDefault();
    const phone = byId('phone').value.replace(/[ ()-]/g, '');
    const otp = byId('otp').value;
    if (step === 'start' && !/^\+[1-9]\d{7,14}$/.test(phone)) {
      identityError.textContent = 'Digite o número com +, código do país e DDD.';
      return;
    }
    if (step === 'verify' && (!isToken(challengeId) || !/^\d{6}$/.test(otp))) return;

    const controls = [...event.currentTarget.querySelectorAll('input, button')];
    for (const control of controls) control.disabled = true;
    identityError.textContent = '';
    identityStatus.textContent = step === 'start' ? 'Enviando o código…' : 'Confirmando o código…';
    try {
      const result = await jsonRequest('/v1/welcome/whatsapp/' + step, signal, step === 'start'
        ? { inviteCode, phone }
        : { inviteCode, challengeId, code: otp });
      if (step === 'start' && isToken(result?.challengeId)) {
        challengeId = result.challengeId;
        identityStatus.textContent = 'Enviamos um código de seis dígitos pelo WhatsApp.';
        identityPanel('otp-form');
      } else if (step === 'verify' && result?.verified === true) {
        await checkWelcome(true);
      } else {
        throw new Error('Invalid WhatsApp response');
      }
    } catch (error) {
      if (signal.aborted) return;
      identityStatus.textContent = '';
      if ([404, 409, 410].includes(error.status) && step === 'start') return inviteIssue(error.status);
      if (error.status === 410) {
        identityPanel('phone-form');
        identityError.textContent = 'Esse código expirou. Peça outro pelo WhatsApp.';
      } else if (error.status === 429) {
        identityError.textContent = 'Aguarde um pouco antes de tentar novamente.';
      } else if (error.status === 422 && step === 'verify') {
        identityError.textContent = 'Código incorreto. Confira os dígitos e tente novamente.';
      } else {
        identityError.textContent = 'Não consegui confirmar pelo WhatsApp. Tente novamente.';
      }
    } finally {
      byId('otp').value = '';
      for (const control of controls) control.disabled = false;
    }
  }

  function localCard(type, props = {}) {
    return renderCard(document, {
      root: 'card', elements: { card: { type, props: { title: CARD_TITLES.get(type), ...props } } },
    });
  }

  // The shared renderer validates the JSON card. Interactive controls are
  // attached locally and are never taken from a Doctor response.
  function inviteeCard(spec, expectedType) {
    const root = typeof spec?.root === 'string' && spec.elements && Object.hasOwn(spec.elements, spec.root)
      ? spec.elements[spec.root] : undefined;
    const title = CARD_TITLES.get(root?.type);
    if (!title || (expectedType && root.type !== expectedType) || !root.props ||
        typeof root.props !== 'object' || Array.isArray(root.props) || root.children?.length) return null;
    const card = renderCard(document, {
      ...spec,
      elements: {
        ...spec.elements, [spec.root]: { ...root, props: { title, ...root.props } },
      },
    });
    if (card.dataset.cardType !== root.type) return null;
    card.querySelector('progress')?.setAttribute('aria-label', 'Progresso da instalação');
    return card;
  }

  function appendMessage(kind, text) {
    const bubble = node('p', 'bubble bubble-' + kind, text);
    conversation.append(bubble);
    scrollThread();
    return bubble;
  }

  function familyActions(card) {
    const list = card.querySelector('.arca-card-list');
    if (!list) return;
    const products = new Set([...list.children].map((item) => item.textContent));
    list.replaceChildren();
    list.className = 'family-list';
    for (const [name, slug] of FAMILY) {
      if (!products.has(name)) continue;
      const row = node('li', 'family-item');
      const title = node('p', '', name);
      row.append(title);
      if (slug === 'automagik') {
        const install = button('Instalar Automagik', () => {
          appendMessage('guest', 'Pode instalar o Automagik.');
          void startInstall();
        }, true);
        install.dataset.product = slug;
        row.append(install);
      } else {
        title.append(node('span', 'arca-pill soon', 'Em breve'));
        const notify = button('', () => void notifyProduct(slug));
        notify.dataset.product = slug;
        row.append(notify);
      }
      list.append(row);
    }
  }

  function refreshFamily() {
    if (!familyCard) return;
    for (const [name, slug] of FAMILY) {
      const control = familyCard.querySelector('[data-product="' + slug + '"]');
      if (!control) continue;
      if (slug === 'automagik') {
        control.disabled = deployBusy || Boolean(deployCard);
      } else {
        const subscribed = notified.has(slug);
        control.textContent = subscribed ? 'Aviso ativado' : 'Quero ser avisado';
        control.setAttribute('aria-label', (subscribed ? 'Aviso ativado para ' : 'Quero ser avisado sobre ') + name);
        control.disabled = subscribed || notifying.has(slug);
      }
    }
  }

  async function notifyProduct(slug) {
    if (notifying.has(slug) || notified.has(slug)) return;
    notifying.add(slug);
    refreshFamily();
    chatError.textContent = '';
    try {
      const result = await jsonRequest('/v1/family/' + slug + '/notify', signal, { inviteCode });
      if (result?.subscribed !== true) throw new Error('Subscription unconfirmed');
      notified.add(slug);
    } catch {
      if (!signal.aborted) chatError.textContent = 'Não consegui ativar o aviso. Tente novamente.';
    } finally {
      notifying.delete(slug);
      if (!signal.aborted) refreshFamily();
    }
  }

  function doctorCard(spec) {
    const card = inviteeCard(spec);
    if (!card) return null;
    if (card.dataset.cardType === 'FamilyMenuCard') {
      familyActions(card);
      if (familyCard) familyCard.replaceWith(card);
      else conversation.append(card);
      familyCard = card;
      refreshFamily();
    } else {
      conversation.append(card);
    }
    scrollThread();
    return card;
  }

  function openChat(welcome) {
    show('chat');
    if (Array.isArray(welcome.notified)) {
      for (const slug of FAMILY.values()) {
        if (welcome.notified.includes(slug)) notified.add(slug);
      }
    }
    if (isToken(welcome.deployment?.projectId) && isToken(welcome.deployment?.deployId)) {
      ({ projectId, deployId } = welcome.deployment);
      void startInstall();
    }
    startTurn = { inviteCode, turnId: newTurnId() };
    void askDoctor(startTurn);
  }

  function setComposer() {
    byId('send').disabled = doctorPending || askingForMic || Boolean(recording);
    byId('voice').disabled = doctorPending || askingForMic || Boolean(audio);
    byId('discard-audio').hidden = !audio && !recording;
    byId('voice').setAttribute('aria-pressed', String(Boolean(recording)));
    byId('voice').setAttribute('aria-label', recording ? 'Parar gravação' : 'Gravar áudio');
  }

  async function askDoctor(body) {
    if (doctorPending) return;
    doctorPending = true;
    chatError.textContent = '';
    chatStatus.textContent = 'Doctor está respondendo…';
    byId('retry-doctor').hidden = true;
    setComposer();
    if (body === startTurn) {
      for (const drawn of partialTurn) {
        if (drawn === familyCard) familyCard = undefined;
        drawn.remove();
      }
    }
    partialTurn = [];
    const drawn = [];
    let bubble;
    let text = '';
    let cards = 0;
    try {
      const { turnId } = await jsonRequest('/v1/doctor/message', signal, body);
      if (!isToken(turnId)) throw new Error('Invalid Doctor turn');
      await readEvents('/v1/doctor/stream?' + new URLSearchParams({ turn: turnId, inviteCode }), signal, (event, value) => {
        if (event === 'done') return true;
        if (event === 'error') throw new Error('Doctor stream error');
        if (event === 'text' && typeof value?.text === 'string') {
          if (text.length + value.text.length > 32_000) throw new Error('Doctor text limit');
          text += value.text;
          if (!bubble) drawn.push(bubble = appendMessage('doctor', ''));
          bubble.textContent = text;
          scrollThread();
        } else if (event === 'card') {
          if (++cards > 32) throw new Error('Doctor card limit');
          const card = doctorCard(value);
          if (card) drawn.push(card);
        }
        return false;
      });
      startTurn = undefined;
    } catch {
      if (!signal.aborted) {
        chatError.textContent = 'A resposta do Doctor foi interrompida. Tente novamente.';
        byId('retry-doctor').hidden = body !== startTurn;
        if (body === startTurn) partialTurn = drawn;
      }
    } finally {
      doctorPending = false;
      if (!signal.aborted) {
        chatStatus.textContent = '';
        setComposer();
      }
    }
  }

  function base64(bytes) {
    let binary = '';
    for (let start = 0; start < bytes.length; start += 8192) {
      binary += String.fromCharCode(...bytes.subarray(start, start + 8192));
    }
    return view.btoa(binary);
  }

  async function sendMessage(event) {
    event.preventDefault();
    if (doctorPending || askingForMic || recording) return;
    const message = messageInput.value.trim();
    const attachment = audio;
    if (!message && !attachment) return;
    const body = { inviteCode, turnId: newTurnId() };
    if (message) body.message = message;
    if (attachment) {
      // Preparing audio must also hold the composer lock.
      askingForMic = true;
      setComposer();
      try {
        body.audio = {
          mimeType: attachment.type,
          data: base64(new Uint8Array(await attachment.arrayBuffer())),
        };
      } catch {
        chatError.textContent = 'Não consegui preparar o áudio. Grave de novo ou escreva sua mensagem.';
        return;
      } finally {
        askingForMic = false;
        setComposer();
      }
    }
    if (signal.aborted) return;
    audio = undefined;
    messageInput.value = '';
    appendMessage('guest', [message, attachment ? 'Mensagem de voz' : ''].filter(Boolean).join('\n'));
    await askDoctor(body);
  }

  function finishRecording(discard = false) {
    if (!recording) return;
    recording.discard ||= discard;
    if (recording.recorder.state !== 'inactive') recording.recorder.stop();
    if (signal.aborted) {
      for (const track of recording.stream.getTracks()) track.stop();
    }
    clearTimeout(recording.timer);
  }

  async function toggleVoice() {
    if (recording) return finishRecording();
    if (audio || doctorPending || askingForMic) return;
    chatError.textContent = '';
    if (!view.MediaRecorder || !view.navigator.mediaDevices?.getUserMedia) {
      chatError.textContent = 'O microfone está indisponível. Você pode escrever sua mensagem.';
      return;
    }
    askingForMic = true;
    setComposer();
    let stream;
    try {
      stream = await view.navigator.mediaDevices.getUserMedia({ audio: true });
      if (signal.aborted) {
        for (const track of stream.getTracks()) track.stop();
        return;
      }
      const recorder = new view.MediaRecorder(stream);
      const chunks = [];
      let size = 0;
      const capture = { stream, recorder, timer: undefined, discard: false };
      recording = capture;
      recorder.addEventListener('dataavailable', ({ data }) => {
        size += data.size;
        if (size > AUDIO_LIMIT) finishRecording(true);
        else if (data.size && !capture.discard) chunks.push(data);
      });
      recorder.addEventListener('error', () => finishRecording(true), { once: true });
      recorder.addEventListener('stop', () => {
        clearTimeout(capture.timer);
        for (const track of stream.getTracks()) track.stop();
        recording = undefined;
        if (signal.aborted) return;
        if (!capture.discard && size) audio = new Blob(chunks, { type: recorder.mimeType });
        chatStatus.textContent = audio ? 'Áudio pronto para enviar.' : '';
        if (size > AUDIO_LIMIT) chatError.textContent = 'O áudio ficou grande demais. Grave uma mensagem mais curta.';
        else if (!capture.discard && !size) chatError.textContent = 'O áudio ficou muito curto. Tente gravar de novo.';
        setComposer();
      }, { once: true });
      recorder.start(500);
      capture.timer = setTimeout(() => finishRecording(), 30_000);
      chatStatus.textContent = 'Gravando… até 30 segundos.';
    } catch {
      for (const track of stream?.getTracks() ?? []) track.stop();
      recording = undefined;
      if (!signal.aborted) chatError.textContent = 'Não consegui acessar o microfone. Você pode escrever sua mensagem.';
    } finally {
      askingForMic = false;
      if (!signal.aborted) setComposer();
    }
  }

  function replaceDeployCard(card) {
    if (deployCard) deployCard.replaceWith(card);
    else conversation.append(card);
    deployCard = card;
    scrollThread();
  }

  function installProgress(stage, spec) {
    const card = inviteeCard(spec, 'InstallProgressCard');
    if (!card?.querySelector('progress') || !Number.isInteger(stage) || stage < 1 || stage > STAGES.length) {
      throw new Error('Invalid deployment progress');
    }
    card.setAttribute('aria-label', 'Instalação ao vivo');
    const steps = node('ol', 'deploy-stages');
    STAGES.forEach((label, index) => {
      const item = node('li', '', label);
      if (index + 1 === stage) item.setAttribute('aria-current', 'step');
      if (index + 1 < stage) item.dataset.complete = '';
      steps.append(item);
    });
    card.append(steps);
    replaceDeployCard(card);
  }

  function playLaunch(card, openLink) {
    if (motion.matches || !view.ArcaArkFlight) return;
    const canvas = node('canvas', 'launch-flight');
    canvas.setAttribute('aria-hidden', 'true');
    card.insertBefore(canvas, openLink);
    openLink.hidden = true;
    scrollThread();
    let flight;
    function finish() {
      signal.removeEventListener('abort', finish);
      motion.removeEventListener('change', reduce);
      flight?.destroy();
      canvas.remove();
      openLink.hidden = false;
      if (!signal.aborted) scrollThread();
    }
    function reduce() {
      if (motion.matches) finish();
    }
    try {
      flight = view.ArcaArkFlight.mount(canvas, {
        scene: 'leave', comp: 'ark', sky: true,
        onFrame: (_, player) => {
          if (flight && player.time() >= player.duration) queueMicrotask(finish);
        },
      });
      signal.addEventListener('abort', finish, { once: true });
      motion.addEventListener('change', reduce);
      flight.play();
    } catch {
      finish();
    }
  }

  function handoff(spec, destination) {
    const url = safeHttps(destination);
    const card = inviteeCard(spec, 'OpenProductCard') ?? localCard('OpenProductCard');
    card.classList.add('handoff');
    if (url) {
      const link = node('a', 'arca-button arca-button-primary', 'Abrir Automagik ↗');
      link.href = url;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      card.append(link);
      replaceDeployCard(card);
      playLaunch(card, link);
    } else {
      card.append(node('p', 'arca-error', 'O endereço do seu espaço está indisponível.'));
      card.append(button('Verificar endereço', () => void startInstall()));
      replaceDeployCard(card);
    }
  }

  function deploymentFailed(value) {
    if (value?.chargedCredits !== 0) throw new Error('Unconfirmed deployment accounting');
    const card = inviteeCard(value.card, 'ErrorRecoveryCard') ?? localCard('ErrorRecoveryCard');
    card.append(node('p', '', 'Nenhum crédito foi cobrado por esta tentativa.'));
    failedDeployId = deployId;
    deployId = undefined;
    deployKey = undefined;
    card.append(button('Tentar de novo', () => void startInstall(), true));
    replaceDeployCard(card);
  }

  async function startInstall() {
    if (deployBusy) return;
    deployBusy = true;
    refreshFamily();
    const rejoining = Boolean(deployId);
    replaceDeployCard(localCard('InstallProgressCard', {
      status: rejoining ? 'Buscando o andamento…' : 'Preparando a instalação…',
    }));
    try {
      if (!projectId) {
        const { templates } = await jsonRequest('/v1/templates', signal);
        const template = Array.isArray(templates) && templates.find((entry) => entry?.product === 'automagik');
        if (!isToken(template?.id)) throw new Error('Automagik template unavailable');
        projectKey ??= view.crypto.randomUUID();
        const project = await jsonRequest('/v1/projects', signal, { inviteCode, templateId: template.id }, projectKey);
        if (!isToken(project?.id)) throw new Error('Invalid project');
        projectId = project.id;
      }
      const path = '/v1/projects/' + projectId + '/deploys';
      if (!deployId) {
        deployKey ??= view.crypto.randomUUID();
        const body = failedDeployId ? { retryOf: failedDeployId } : {};
        const deploy = await jsonRequest(path, signal, body, deployKey);
        if (!isToken(deploy?.id)) throw new Error('Invalid deployment');
        deployId = deploy.id;
        failedDeployId = undefined;
      }
      await readEvents(path + '/' + deployId + '/stream', signal, (event, value) => {
        if (event === 'progress') installProgress(value?.stage, value?.card);
        if (event === 'failed') {
          deploymentFailed(value);
          return true;
        }
        if (event === 'ready') {
          handoff(value?.card, value?.url);
          return true;
        }
        return false;
      });
    } catch {
      if (!signal.aborted) {
        const card = localCard('ErrorRecoveryCard', rejoining || deployId
          ? { error: 'Perdi a conexão com a instalação.', recovery: 'Reconecte para acompanhar a mesma tentativa.' }
          : { error: 'Não consegui confirmar o início da instalação.' });
        card.append(button(deployId ? 'Reconectar' : 'Tentar de novo', () => void startInstall(), true));
        replaceDeployCard(card);
      }
    } finally {
      deployBusy = false;
      if (!signal.aborted) refreshFamily();
    }
  }

  byId('start').addEventListener('click', () => void checkWelcome(), { signal });
  byId('reload-invite').addEventListener('click', () => void loadInvite(), { signal });
  byId('retry-session').addEventListener('click', () => void checkWelcome(), { signal });
  byId('show-phone').addEventListener('click', () => {
    identityError.textContent = '';
    identityStatus.textContent = '';
    identityPanel('phone-form');
  }, { signal });
  document.querySelector('[data-back-to-id]').addEventListener('click', () => {
    identityError.textContent = '';
    identityStatus.textContent = '';
    identityPanel('identity-actions');
    byId('show-phone').focus();
  }, { signal });
  byId('resend-otp').addEventListener('click', () => {
    identityError.textContent = '';
    identityStatus.textContent = '';
    identityPanel('phone-form');
  }, { signal });
  byId('phone-form').addEventListener('submit', (event) => void whatsapp(event, 'start'), { signal });
  byId('otp-form').addEventListener('submit', (event) => void whatsapp(event, 'verify'), { signal });
  byId('composer').addEventListener('submit', (event) => void sendMessage(event), { signal });
  messageInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      byId('composer').requestSubmit();
    }
  }, { signal });
  byId('retry-doctor').addEventListener('click', () => {
    if (startTurn) void askDoctor(startTurn);
  }, { signal });
  byId('voice').addEventListener('click', () => void toggleVoice(), { signal });
  byId('discard-audio').addEventListener('click', () => {
    finishRecording(true);
    audio = undefined;
    chatStatus.textContent = '';
    setComposer();
  }, { signal });

  view.addEventListener('pagehide', () => {
    lifetime.abort();
    finishRecording(true);
    audio = undefined;
  }, { once: true });
  view.addEventListener('pageshow', (event) => {
    if (event.persisted) view.location.reload();
  });

  async function startJourney() {
    if (isToken(inviteCode) && query.get('identity') !== 'return' && !motion.matches && view.ArcaArkSplash) {
      byId('journey').inert = true;
      await view.ArcaArkSplash.run();
      byId('journey').inert = false;
    }
    if (!signal.aborted) await loadInvite();
  }
  void startJourney();
}

mountInvitee(document);
