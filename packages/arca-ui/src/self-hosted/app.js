export function mountOnboarding(document, { installTheme, renderCard }) {
  const view = document.defaultView;
  const element = (id) => document.getElementById(id);
  const wizard = element('wizard');
  const header = element('app-header');
  const stage = element('stage');
  const stepNames = ['identity', 'provider', 'cluster'];
  const steps = ['loading', ...stepNames].map((name) => element(name + '-step'));
  const progress = element('wizard-progress');
  const motion = view.matchMedia('(prefers-reduced-motion: reduce)');
  const providerChoices = [...document.querySelectorAll('#provider-choices button')];
  const providerKeyForm = element('provider-key-form');
  const providerKey = element('provider-key');
  const providerError = element('provider-error');
  const deepseekChoice = element('deepseek-choice');
  const pairingForm = element('pairing-form');
  const pairingInput = element('pairing-link');
  const pairingError = element('pairing-error');
  const chatPairing = element('chat-pairing');
  const chatJoin = element('chat-join');
  const chatInput = element('chat-message');
  const chatStatus = element('chat-status');
  const chatError = element('chat-error');
  const starters = [...document.querySelectorAll('[data-message]')];
  const conversation = element('conversation');
  const history = [];
  let state;
  let screen = 'wizard';
  let step = 'loading';
  let introPlaying = false;
  let bootstrapPending = false;
  let providerPending = false;
  let pairingPending = false;
  let chatPending = false;
  let clusterRevision = 0;

  installTheme(document.documentElement, element('theme-toggle'));

  function focusActive() {
    if (introPlaying) return;
    const heading = screen === 'wizard'
      ? element(step + '-step').querySelector('h1')
      : element(screen === 'chat' ? 'doctor-title' : 'launch-title');
    heading.focus({ preventScroll: true });
  }

  function showScreen(name) {
    screen = name;
    for (const panel of [wizard, element('launch'), element('chat')]) panel.hidden = panel.id !== name;
    element('chat-heading').hidden = name !== 'chat';
    focusActive();
  }

  function showStep(name) {
    step = name;
    for (const panel of steps) panel.hidden = panel.id !== name + '-step';
    const index = stepNames.indexOf(name);
    progress.hidden = index < 1;
    if (index >= 0) {
      progress.setAttribute('aria-label', 'Step ' + (index + 1) + ' of ' + stepNames.length);
      [...progress.children].forEach((dot, position) => {
        dot.dataset.state = position === index ? 'current' : position < index ? 'done' : 'next';
      });
    }
    focusActive();
  }

  function playIntro() {
    try {
      if (view.sessionStorage.getItem('ark-splash')) return;
      view.sessionStorage.setItem('ark-splash', '1');
    } catch {
      // The intro still works when storage is unavailable.
    }
    if (motion.matches || !view.ArcaArkSplash) return;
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
      throw new Error('Could not reach this node. Try again.');
    }
    const result = await response.json().catch(() => null);
    if (!response.ok || !result || typeof result !== 'object' || Array.isArray(result)) {
      throw new Error(typeof result?.error === 'string' && result.error
        ? result.error
        : 'This node could not complete the request. Try again.');
    }
    return result;
  }

  function showError(output, error, privateValue = '') {
    output.textContent = (privateValue ? error.message.replaceAll(privateValue, '•••') : error.message)
      .slice(0, 1000);
  }

  function updateIdentity(idStatus) {
    const description = element('identity-description');
    const connect = element('identity-connect');
    const link = element('identity-link');
    let destination;
    if (idStatus?.mode === 'ready' && idStatus.connected !== true) {
      try {
        const url = new URL(idStatus.providerUrl);
        if (url.protocol === 'https:' && !url.username && !url.password) destination = url;
      } catch {
        // The provider link is optional until the server supplies a valid URL.
      }
    }
    connect.hidden = !destination;
    if (destination) link.href = destination.href;
    else link.removeAttribute('href');

    if (idStatus?.mode === 'ready' && idStatus.connected === true) {
      description.textContent = idStatus.userName
        ? 'Signed in with Automagik ID as ' + idStatus.userName + '. Continue to set up this node.'
        : 'Your Automagik ID is connected. Continue to set up this node.';
    } else if (destination) {
      description.textContent = 'Use your Automagik ID to connect this node to your account.';
    } else if (idStatus?.mode === 'ready') {
      description.textContent = 'Automagik ID is ready. Continue to set up this node.';
    } else {
      description.textContent = 'Your single Automagik ID will connect here when it’s available. You can set up this node now.';
    }
  }

  function updateProvider() {
    const available = new Set(
      (Array.isArray(state.provider.detectedAcp) ? state.provider.detectedAcp : [])
        .filter((provider) => provider?.available === true)
        .map((provider) => provider.id),
    );
    for (const choice of providerChoices) {
      const badge = choice.querySelector('.detected');
      if (badge) badge.hidden = !available.has(choice.dataset.provider);
    }
  }

  function clusterSnapshot(cluster) {
    const peers = (Array.isArray(cluster?.peers) ? cluster.peers : []).filter(
      (peer) => typeof peer?.name === 'string' && typeof peer.connected === 'boolean',
    ).map(({ name, connected }) => ({ name, connected }));
    const peerCount = Number.isSafeInteger(cluster?.peerCount) && cluster.peerCount >= 0
      ? cluster.peerCount
      : peers.length;
    return { linked: cluster?.linked === true, peers, peerCount };
  }

  function refreshCluster(cluster) {
    const next = clusterSnapshot(cluster);
    const previous = state.cluster;
    if (previous && JSON.stringify(previous) === JSON.stringify(next)) return;

    state.cluster = next;
    const count = next.peerCount + (next.peerCount === 1 ? ' peer' : ' peers');
    const summary = next.linked ? 'Cluster linked · ' + count : 'Standalone';
    for (const status of document.querySelectorAll('[data-cluster-status]')) {
      const labels = [[summary, next.linked], ...next.peers.map(({ name, connected }) =>
        [name + (connected ? ' · Connected' : ' · Disconnected'), connected])];
      status.replaceChildren(...labels.map(([text, connected]) => {
        const pill = document.createElement('span');
        pill.className = 'arca-pill';
        if (connected) pill.dataset.state = 'ready';
        pill.textContent = text;
        return pill;
      }));
    }
    pairingForm.hidden = next.linked;
    chatJoin.hidden = next.linked;
    if (next.linked && !chatPairing.hidden) closeChatPairing(chatInput);
    element('continue-cluster').textContent = next.linked ? 'Open Doctor →' : 'Continue standalone →';
  }

  function setProjects(hasProjects) {
    element('projects-starter').hidden = hasProjects !== true;
  }

  async function loadBootstrap() {
    if (bootstrapPending) return;
    bootstrapPending = true;
    const revision = clusterRevision;
    const retry = element('retry-bootstrap');
    const status = element('bootstrap-status');
    if (!state) {
      retry.hidden = true;
      status.textContent = 'Reading this node’s setup.';
    }
    try {
      const data = await request('bootstrap');
      if (typeof data.nodeName !== 'string' || typeof data.onboardingComplete !== 'boolean' ||
          !data.provider || typeof data.provider.configured !== 'boolean') {
        throw new Error('This node returned an incomplete setup response. Try again.');
      }
      if (state) {
        if (!pairingPending && revision === clusterRevision) refreshCluster(data.cluster);
        if (screen === 'wizard' && step === 'identity') updateIdentity(data.idStatus);
        if (screen === 'wizard' && step === 'provider' && !providerPending) {
          state.provider.detectedAcp = data.provider.detectedAcp;
          updateProvider();
        }
        return;
      }

      state = { nodeName: data.nodeName, provider: data.provider };
      const nodePill = element('node-pill');
      nodePill.textContent = state.nodeName;
      nodePill.dataset.state = data.incusReady === true ? 'ready' : 'pending';
      nodePill.hidden = false;
      updateIdentity(data.idStatus);
      updateProvider();
      refreshCluster(data.cluster);
      setProjects(data.hasProjects);
      if (data.onboardingComplete) {
        openChat();
      } else {
        playIntro();
        showStep(state.provider.configured ? 'cluster' : 'identity');
      }
    } catch (error) {
      if (!state) {
        showError(status, error);
        retry.hidden = false;
        if (document.activeElement === document.body) retry.focus();
      }
    } finally {
      bootstrapPending = false;
    }
  }

  function showKeyForm(open) {
    providerKeyForm.hidden = !open;
    deepseekChoice.setAttribute('aria-expanded', String(open));
    providerError.textContent = '';
    if (open) providerKey.focus();
    else providerKey.value = '';
  }

  async function configureProvider(kind, apiKey) {
    if (providerPending) return;
    providerPending = true;
    const submit = providerKeyForm.querySelector('button');
    const origin = document.activeElement;
    providerError.textContent = '';
    for (const button of [...providerChoices, submit]) button.disabled = true;

    try {
      const result = await request('provider', apiKey === undefined ? { kind } : { kind, apiKey });
      if (result.ok !== true || result.configured !== true) throw new Error('The provider could not be configured.');
      Object.assign(state.provider, { configured: true, kind: result.kind, label: result.label });
      showKeyForm(false);
      showStep('cluster');
    } catch (error) {
      showError(providerError, error, apiKey);
    } finally {
      for (const button of [...providerChoices, submit]) button.disabled = false;
      providerPending = false;
      if (step === 'provider') origin?.focus();
    }
  }

  function closeChatPairing(focusTarget) {
    chatPairing.hidden = true;
    chatJoin.setAttribute('aria-expanded', 'false');
    pairingInput.value = '';
    pairingError.textContent = '';
    focusTarget.focus();
  }

  async function joinCluster(event) {
    event.preventDefault();
    if (pairingPending || state.cluster.linked) return;
    const link = pairingInput.value.trim();
    if (!link) {
      pairingError.textContent = 'Paste a pairing link to continue.';
      pairingInput.focus();
      return;
    }

    const continueButton = element('continue-cluster');
    const closeButton = element('close-pairing');
    const submit = pairingForm.querySelector('button');
    pairingPending = true;
    clusterRevision++;
    for (const button of [submit, continueButton, closeButton]) button.disabled = true;
    pairingError.textContent = '';
    let joined = false;

    try {
      const result = await request('cluster/join', { link });
      if (result.ok !== true) throw new Error('The node could not join the cluster.');
      pairingInput.value = '';
      refreshCluster({ linked: true, peerCount: result.peerCount, peers: result.peers });
      joined = true;
      if (screen === 'wizard') {
        element('cluster-step').querySelector('.step-description').textContent = 'This node joined your personal cluster.';
      }
    } catch (error) {
      showError(pairingError, error, link);
      pairingInput.focus();
    } finally {
      for (const button of [submit, continueButton, closeButton]) button.disabled = false;
      pairingPending = false;
      if (joined && screen === 'wizard') continueButton.focus();
    }
  }

  function openChat() {
    element('chat-node').textContent = state.nodeName;
    element('chat-provider').textContent = state.provider.label ?? '';
    showScreen('chat');
  }

  function launchDoctor() {
    if (pairingPending || screen !== 'wizard') return;
    if (motion.matches || !view.ArcaArkFlight) {
      openChat();
      return;
    }
    element('launch-detail').textContent = [state.nodeName, state.provider.label].filter(Boolean).join(' · ');
    showScreen('launch');

    let launchFlight;
    try {
      launchFlight = view.ArcaArkFlight.mount(element('launch-flight'), { scene: 'loop', comp: 'ark', sky: true });
    } catch {
      openChat();
      return;
    }

    const finish = () => {
      view.clearTimeout(leaveTimer);
      view.clearTimeout(finishTimer);
      motion.removeEventListener('change', reduce);
      launchFlight.destroy();
      openChat();
    };
    const reduce = () => { if (motion.matches) finish(); };
    const leaveTimer = view.setTimeout(() => {
      launchFlight.setScene('leave');
      launchFlight.play();
    }, 1250);
    const finishTimer = view.setTimeout(finish, 2350);
    motion.addEventListener('change', reduce);
    launchFlight.play();
  }

  function appendBubble(kind, text) {
    const bubble = document.createElement('div');
    bubble.className = 'bubble bubble-' + kind;
    bubble.textContent = text;
    conversation.append(bubble);
    return bubble;
  }

  async function sendMessage(message) {
    if (chatPending || !message) return;
    chatPending = true;
    const source = document.activeElement;
    const send = element('send-message');
    const atBottom = document.documentElement.scrollHeight - view.innerHeight - view.scrollY < 80;
    for (const button of [send, ...starters]) button.disabled = true;
    chatError.textContent = '';
    chatStatus.textContent = 'Doctor is responding…';
    const userBubble = appendBubble('user', message);

    try {
      const result = await request('doctor/chat', { message, history });
      if (typeof result.reply !== 'string' || !Array.isArray(result.cards)) {
        throw new Error('Doctor returned an incomplete response. Try again.');
      }
      history.push({ role: 'user', content: message }, { role: 'assistant', content: result.reply });
      appendBubble('doctor', result.reply);
      for (const spec of result.cards) conversation.append(renderCard(document, spec));
      if (typeof result.provider === 'string') element('chat-provider').textContent = result.provider;
      setProjects(result.hasProjects);
      if (chatInput.value.trim() === message) chatInput.value = '';
      if (atBottom) view.scrollTo(0, document.documentElement.scrollHeight);
    } catch (error) {
      userBubble.remove();
      if (!chatInput.value) chatInput.value = message;
      showError(chatError, error);
    } finally {
      chatPending = false;
      chatStatus.textContent = '';
      for (const button of [send, ...starters]) button.disabled = false;
      if (document.activeElement === document.body || source === send) chatInput.focus({ preventScroll: true });
    }
  }

  element('retry-bootstrap').addEventListener('click', loadBootstrap);
  element('continue-identity').addEventListener('click', () => showStep('provider'));
  for (const button of providerChoices.filter((choice) => choice.dataset.provider)) {
    button.addEventListener('click', () => {
      showKeyForm(false);
      void configureProvider(button.dataset.provider);
    });
  }
  deepseekChoice.addEventListener('click', () => showKeyForm(providerKeyForm.hidden));
  providerKeyForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const apiKey = providerKey.value.trim();
    if (apiKey) void configureProvider('deepseek-key', apiKey);
    else showError(providerError, new Error('Enter a DeepSeek API key.'));
  });
  pairingForm.addEventListener('submit', joinCluster);
  element('continue-cluster').addEventListener('click', launchDoctor);
  chatJoin.addEventListener('click', () => {
    element('chat-pairing-form').append(pairingForm);
    chatPairing.hidden = false;
    chatJoin.setAttribute('aria-expanded', 'true');
    pairingInput.focus();
  });
  element('close-pairing').addEventListener('click', () => closeChatPairing(chatJoin));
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
  element('voice-button').addEventListener('click', () => {
    if (!chatPending) chatStatus.textContent = 'Voice input is coming soon.';
  });
  view.addEventListener('focus', () => { if (state) void loadBootstrap(); });
  view.setInterval(() => {
    if (state && !document.hidden) void loadBootstrap();
  }, 3000);

  void loadBootstrap();
}
