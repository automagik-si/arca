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

export function mountOnboarding(document, { installTheme, renderCard }) {
  const view = document.defaultView;
  const element = (id) => document.getElementById(id);
  const header = element('app-header');
  const stage = element('stage');
  const screens = [...stage.querySelectorAll('.screen')];
  const steps = [...stage.querySelectorAll('.wizard-step')];
  const motion = view.matchMedia('(prefers-reduced-motion: reduce)');
  const startId = element('identity-start');
  const refreshId = element('refresh-identity');
  const identityError = element('identity-error');
  const identityFeedback = element('identity-feedback');
  const acpChoices = [...document.querySelectorAll('[data-provider]')];
  const keyForm = element('provider-key-form');
  const keyInput = element('provider-key');
  const keyChoice = element('deepseek-choice');
  const providerError = element('provider-error');
  const providerStatus = element('provider-status');
  const back = element('back-from-provider');
  const chatInput = element('chat-message');
  const chatProvider = element('chat-provider');
  const chatStatus = element('chat-status');
  const chatError = element('chat-error');
  const starters = [...document.querySelectorAll('[data-message]')];
  const conversation = element('conversation');
  const history = [];
  const encoder = new TextEncoder();
  const turnBuffer = new Uint8Array(4000);
  let state;
  let screen = 'wizard';
  let step = 'loading';
  let introPlaying = false;
  let bootstrapPending = false;
  let providerPending = false;
  let chatPending = false;
  let returnedFromChat = false;

  installTheme(document.documentElement, element('theme-toggle'));

  function transition(update) {
    if (!introPlaying && !motion.matches && document.startViewTransition) {
      document.startViewTransition(update);
    } else {
      update();
    }
  }

  function focusActive() {
    if (introPlaying) return;
    const heading = screen === 'wizard'
      ? element(step + '-step').querySelector('h1')
      : element(screen === 'chat' ? 'doctor-title' : 'launch-title');
    heading.focus({ preventScroll: true });
  }

  function showScreen(name) {
    const hadChat = screen === 'chat';
    screen = name;
    for (const panel of screens) panel.hidden = panel.id !== name;
    element('chat-heading').hidden = name !== 'chat';
    // The composer stays below the conversation. A long thread must not offset the wizard.
    if (hadChat && name !== 'chat') view.scrollTo(0, 0);
    focusActive();
  }

  function showStep(name) {
    if (name === 'identity') identityFeedback.textContent = identityError.textContent = '';
    step = name;
    for (const panel of steps) panel.hidden = panel.id !== name + '-step';
    element('wizard-progress').hidden = name !== 'provider' || returnedFromChat;
    back.textContent = returnedFromChat ? '← Voltar à conversa' : '← Voltar';
    showScreen('wizard');
  }

  function playIntro() {
    if (motion.matches || !view.ArcaArkSplash) return;
    try {
      if (view.sessionStorage.getItem('ark-splash')) return;
      view.sessionStorage.setItem('ark-splash', '1');
    } catch {
      // Continue when storage is unavailable.
    }
    introPlaying = true;
    header.inert = stage.inert = true;
    view.ArcaArkSplash.run().finally(() => {
      header.inert = stage.inert = false;
      introPlaying = false;
      focusActive();
    });
  }

  async function request(path, body) {
    const options = { cache: 'no-store', redirect: 'error', headers: { Accept: 'application/json' } };
    if (body !== undefined) {
      options.method = 'POST';
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body);
    }
    let response;
    try {
      response = await view.fetch('/api/local/' + path, options);
    } catch {
      throw new Error('Não foi possível acessar este nó. Tente novamente.');
    }
    const result = await response.json().catch(() => null);
    if (!response.ok || !result || typeof result !== 'object' || Array.isArray(result)) {
      throw new Error(typeof result?.error === 'string' && result.error
        ? result.error
        : 'Este nó não conseguiu concluir a solicitação. Tente novamente.');
    }
    return result;
  }

  function updateIdentity(idStatus) {
    const ready = idStatus?.mode === 'ready';
    const connected = ready && idStatus.connected === true;
    const signedOut = ready && idStatus.connected === false;
    const start = signedOut && idStatus.startPath === '/api/local/identity/start';
    const provider = idStatus?.providerUrl;
    const destination = signedOut && idStatus.startPath == null
      ? trustedHttpsHref(provider === AUTOMAGIK_ID_ORIGIN ? provider + '/' : provider, AUTOMAGIK_ID_ORIGIN)
      : null;
    const link = element('identity-link');
    const focus = document.activeElement;
    startId.hidden = !start;
    link.hidden = !destination;
    if (destination) link.href = destination;
    else link.removeAttribute('href');
    refreshId.hidden = element('identity-connect').hidden = !start && !destination;
    if (refreshId.hidden) identityFeedback.textContent = identityError.textContent = '';
    element('identity-owner').hidden = !connected;
    element('identity-local').hidden = connected;

    const title = element('identity-title');
    const description = element('identity-description');
    const initials = element('owner-initials');
    const label = element('owner-label');
    const detail = element('owner-detail');
    if (connected) {
      const name = typeof idStatus.userName === 'string' ? idStatus.userName.trim() : '';
      const parts = name.split(/\s+/u);
      const first = Array.from(parts[0])[0] || '';
      const last = parts.length > 1 ? Array.from(parts.at(-1))[0] : '';
      title.textContent = name ? 'Bem-vindo de volta, ' + parts[0] : 'Bem-vindo de volta';
      description.textContent = 'Encontramos seu Automagik ID nesta máquina. Agora escolha a IA do Doctor.';
      initials.textContent = name ? (first + last).toUpperCase() : 'ID';
      label.textContent = name ? 'Continuar como ' + name : 'Continuar com meu ID';
      detail.textContent = idStatus.offline === true
        ? 'Sem internet · Seu ID foi reconhecido neste aparelho.'
        : 'Mesmo ID do Arca Cloud · Configuração local';
    } else {
      title.textContent = 'Seu Arca está pronto pra começar';
      description.textContent = start || destination
        ? 'Use seu Automagik ID ou configure o Doctor só nesta máquina.'
        : 'Seu Automagik ID ainda não está conectado. Você pode começar por aqui.';
      initials.textContent = label.textContent = detail.textContent = '';
    }
    if (focus?.closest('[hidden]') && element('identity-step').contains(focus)) focusActive();
  }

  function resetIdentityStart() {
    startId.disabled = refreshId.disabled = false;
    identityFeedback.textContent = '';
  }

  async function startIdentity() {
    if (startId.disabled) return;
    startId.disabled = refreshId.disabled = true;
    identityError.textContent = '';
    identityFeedback.textContent = 'Abrindo o Automagik ID…';
    try {
      const result = await request('identity/start', {});
      if (startId.hidden || screen !== 'wizard' || step !== 'identity') return resetIdentityStart();
      const href = trustedHttpsHref(result.authorizeUrl, AUTOMAGIK_ID_ORIGIN);
      if (!href) throw new Error('Invalid sign-in destination');
      // Keep the action disabled while the browser waits for the new document.
      view.location.assign(href);
    } catch {
      resetIdentityStart();
      identityError.textContent = 'Não foi possível abrir o Automagik ID. Tente de novo ou continue neste nó.';
    }
  }

  function updateChoices() {
    const detected = state.provider.detectedAcp;
    for (const choice of acpChoices) {
      const available = Array.isArray(detected) && detected.some(
        (item) => item?.id === choice.dataset.provider && item.available === true,
      );
      choice.disabled = providerPending || !available;
      choice.querySelector('.detected').hidden = !available;
      const text = choice.querySelector('.availability');
      text.textContent = available ? text.dataset.available : 'Não instalado nesta máquina';
    }
    keyChoice.disabled = back.disabled = keyForm.querySelector('button').disabled = providerPending;
    keyInput.readOnly = providerPending;
  }

  function setProjects(hasProjects) {
    element('projects-starter').hidden = hasProjects !== true;
  }

  async function loadBootstrap(manual = false) {
    if (bootstrapPending || startId.disabled) return;
    bootstrapPending = true;
    if (manual) {
      identityError.textContent = '';
      identityFeedback.textContent = 'Verificando seu ID…';
    }
    const retry = element('retry-bootstrap');
    const status = element('bootstrap-status');
    if (!state) {
      retry.hidden = true;
      status.textContent = 'Lendo a configuração do nó…';
    }
    try {
      const data = await request('bootstrap');
      if (startId.disabled) return;
      if (typeof data.nodeName !== 'string' || typeof data.arcaVersion !== 'string' ||
          typeof data.provider?.configured !== 'boolean') {
        throw new Error('Este nó retornou uma configuração incompleta. Tente novamente.');
      }
      if (state) {
        updateIdentity(data.idStatus);
        if (identityError.hasAttribute('data-retrying')) {
          identityError.textContent = '';
          identityError.removeAttribute('data-retrying');
        }
        if (manual && !element('identity-connect').hidden) {
          identityFeedback.textContent = 'Aguardando a confirmação do Automagik ID.';
        }
        if (screen === 'wizard' && step === 'provider' && !providerPending) {
          state.provider.detectedAcp = data.provider.detectedAcp;
          updateChoices();
        }
        return;
      }
      state = data;
      const nodePill = element('node-pill');
      nodePill.textContent = state.nodeName + ' · Arca ' + state.arcaVersion;
      nodePill.dataset.state = state.incusReady === true ? 'ready' : 'pending';
      nodePill.hidden = false;
      updateIdentity(data.idStatus);
      updateChoices();
      setProjects(data.hasProjects);
      if (state.provider.configured) {
        openChat();
      } else {
        showStep('identity');
        playIntro();
      }
    } catch (error) {
      if (startId.disabled) return;
      if (state && screen === 'wizard') {
        updateIdentity(null);
        identityError.setAttribute('data-retrying', '');
        identityError.textContent = 'Não foi possível consultar o nó. Tentaremos novamente em instantes.';
      } else if (!state) {
        status.textContent = error.message;
        retry.hidden = false;
        retry.focus();
      }
    } finally {
      bootstrapPending = false;
    }
  }

  function showKeyForm(open) {
    keyForm.hidden = !open;
    keyChoice.setAttribute('aria-expanded', String(open));
    providerError.textContent = '';
    if (open) keyInput.focus();
    else keyInput.value = '';
  }

  async function configureProvider(kind, apiKey) {
    if (providerPending) return;
    providerPending = true;
    const origin = document.activeElement;
    providerError.textContent = '';
    providerStatus.textContent = 'Verificando provedor…';
    updateChoices();
    try {
      const result = await request('provider', apiKey === undefined ? { kind } : { kind, apiKey });
      if (result.ok !== true || result.configured !== true || typeof result.label !== 'string') {
        throw new Error('Não foi possível configurar o provedor.');
      }
      Object.assign(state.provider, { configured: true, kind: result.kind, label: result.label });
      showKeyForm(false);
      transition(returnedFromChat ? openChat : launchDoctor);
    } catch (error) {
      providerError.textContent = (apiKey ? error.message.replaceAll(apiKey, '•••') : error.message).slice(0, 1000);
      queueMicrotask(() => (apiKey ? keyInput : origin)?.focus());
      if (apiKey === undefined) void loadBootstrap();
    } finally {
      providerPending = false;
      providerStatus.textContent = '';
      updateChoices();
    }
  }

  function setChatProvider(label) {
    chatProvider.textContent = label;
    chatProvider.setAttribute('aria-label', 'Trocar provedor de IA · ' + label);
    chatProvider.title = 'Trocar provedor de IA';
  }

  function openChat() {
    returnedFromChat = false;
    element('chat-node').textContent = state.nodeName;
    element('chat-node-status').textContent = state.incusReady ? 'Incus disponível' : 'Incus indisponível';
    element('chat-node-icon').textContent = state.incusReady ? '✓' : '!';
    element('chat-node-icon').dataset.ready = String(state.incusReady === true);
    setChatProvider(state.provider.label);
    showScreen('chat');
  }

  function launchDoctor() {
    if (motion.matches || !view.ArcaArkFlight) {
      openChat();
      return;
    }
    element('launch-title').textContent = 'Ligando seu Doctor em ' + state.nodeName + '…';
    element('launch-detail').textContent = state.provider.label + ' · preparando conversa';
    showScreen('launch');

    let flight;
    try {
      flight = view.ArcaArkFlight.mount(element('launch-flight'), { scene: 'loop', comp: 'ark', sky: true });
    } catch {
      openChat();
      return;
    }

    function finish() {
      view.clearTimeout(leaveTimer);
      view.clearTimeout(finishTimer);
      motion.removeEventListener('change', reduce);
      flight.destroy();
      transition(openChat);
    }
    const reduce = () => { if (motion.matches) finish(); };
    const leaveTimer = view.setTimeout(() => {
      flight.setScene('leave');
      flight.play();
    }, 1250);
    const finishTimer = view.setTimeout(finish, 2350);
    motion.addEventListener('change', reduce);
    flight.play();
  }

  function appendReply(reply, cards) {
    const entry = document.createElement('div');
    entry.className = 'doctor-message';
    entry.append(document.querySelector('.doctor-byline').cloneNode(true));
    const text = document.createElement('p');
    text.textContent = reply;
    entry.append(text, ...cards);
    conversation.append(entry);
  }

  async function sendMessage(message) {
    if (chatPending || !message || screen !== 'chat') return;
    if (encoder.encodeInto(message, turnBuffer).read < message.length) {
      chatError.textContent = 'A mensagem excede o limite de 4.000 bytes.';
      return;
    }
    chatPending = true;
    const source = document.activeElement;
    const send = element('send-message');
    const controls = [send, chatProvider, ...starters];
    for (const button of controls) button.disabled = true;
    chatError.textContent = '';
    chatStatus.textContent = 'Doctor está respondendo…';
    const user = document.createElement('p');
    user.className = 'bubble-user';
    user.textContent = message;
    conversation.append(user);
    const scrollToLatest = () => conversation.lastElementChild.scrollIntoView({ block: 'nearest' });
    scrollToLatest();
    try {
      const result = await request('doctor/chat', { message, history });
      if (typeof result.reply !== 'string' || !Array.isArray(result.cards)) {
        throw new Error('O Doctor retornou uma resposta incompleta. Tente novamente.');
      }
      const shortcut = '[data-card-type="OpenProductCard"]';
      const cards = result.cards.map((spec) => renderCard(document, spec)).filter(
        (card) => result.hasProjects === true || !card.matches(shortcut),
      );
      if (result.hasProjects !== true) {
        for (const card of cards) {
          for (const child of card.querySelectorAll(shortcut)) child.remove();
        }
      }
      const historyReply = result.reply.slice(0, encoder.encodeInto(result.reply, turnBuffer).read);
      history.push({ role: 'user', content: message }, { role: 'assistant', content: historyReply });
      if (history.length > 12) history.splice(0, 2);
      appendReply(result.reply, cards);
      if (typeof result.provider === 'string') setChatProvider(result.provider);
      setProjects(result.hasProjects);
      if (chatInput.value.trim() === message) chatInput.value = '';
      scrollToLatest();
    } catch (error) {
      user.remove();
      if (!chatInput.value) chatInput.value = message;
      chatError.textContent = error.message.slice(0, 1000);
    } finally {
      chatPending = false;
      chatStatus.textContent = '';
      for (const button of controls) button.disabled = false;
      if (document.activeElement === document.body || source === send) chatInput.focus({ preventScroll: true });
    }
  }

  element('retry-bootstrap').addEventListener('click', () => loadBootstrap());
  startId.addEventListener('click', startIdentity);
  refreshId.addEventListener('click', () => loadBootstrap(true));
  for (const id of ['continue-identity', 'continue-owner']) {
    element(id).addEventListener('click', () => transition(() => showStep('provider')));
  }
  back.addEventListener('click', () => {
    showKeyForm(false);
    transition(returnedFromChat ? openChat : () => showStep('identity'));
  });
  chatProvider.addEventListener('click', () => {
    returnedFromChat = true;
    transition(() => showStep('provider'));
    void loadBootstrap();
  });
  for (const choice of acpChoices) {
    choice.addEventListener('click', () => {
      showKeyForm(false);
      void configureProvider(choice.dataset.provider);
    });
  }
  keyChoice.addEventListener('click', () => showKeyForm(keyForm.hidden));
  keyForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const apiKey = keyInput.value.trim();
    if (apiKey) void configureProvider('deepseek-key', apiKey);
    else providerError.textContent = 'Informe uma chave API DeepSeek válida.';
  });
  for (const button of starters) {
    button.addEventListener('click', () => void sendMessage(button.dataset.message));
  }
  element('chat-form').addEventListener('submit', (event) => {
    event.preventDefault();
    void sendMessage(chatInput.value.trim());
  });
  chatInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      void sendMessage(chatInput.value.trim());
    }
  });
  function refreshWizard() {
    if (state && screen === 'wizard' && !document.hidden) void loadBootstrap();
  }
  view.addEventListener('focus', refreshWizard);
  view.addEventListener('pageshow', event => {
    if (event.persisted) {
      resetIdentityStart();
      refreshWizard();
    }
  });
  view.setInterval(refreshWizard, 3000);

  void loadBootstrap();
}

mountOnboarding(document, { installTheme, renderCard });
