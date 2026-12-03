const chiefBuildInPublic = 'build_in_public_summary';
const chiefOperations = new Map([
  ['incident_diagnostics', 'Diagnóstico de incidentes'],
  [chiefBuildInPublic, 'Resumo semanal'],
  ['instance_move', 'Executar migração'],
  ['pricing_margin', 'Publicar preços'],
  ['ptax_credit_grant', 'Conceder crédito PTAX'],
]);
const chiefDraftStates = ['read_only', 'signature_required'];
const chiefResumeStates = ['signature_required', 'signed', 'executed', 'expired'];
const chiefOverrideWarning = 'OverrideBelowCost · Há preços abaixo do custo.';
const chiefId = (value) => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(value);

function proposalCard(document, renderCard, proposal, resumeId) {
  if (!chiefId(proposal?.id) || !chiefOperations.has(proposal.kind) ||
      !(resumeId ? chiefResumeStates : chiefDraftStates).includes(proposal.state) ||
      (resumeId && proposal.id !== resumeId)) return null;

  const { kind, state, spec } = proposal;
  const pricing = kind === 'pricing_margin';
  const readOnly = kind === 'incident_diagnostics' || kind === chiefBuildInPublic;
  if ((readOnly && state !== 'read_only') ||
      (state === 'read_only' && !readOnly && !pricing) ||
      (pricing ? typeof proposal.overrideBelowCost !== 'boolean' : Object.hasOwn(proposal, 'overrideBelowCost')) ||
      (state !== 'read_only' && (typeof proposal.expiresAt !== 'string' ||
        !Number.isFinite(Date.parse(proposal.expiresAt)))) ||
      (state !== 'signature_required' && proposal.stepUpUrl != null)) return null;

  if (!isRecord(spec) || Object.keys(spec).length !== 2 || !chiefId(spec.root) ||
      !isRecord(spec.elements) || Object.keys(spec.elements).length !== 1 ||
      !Object.hasOwn(spec.elements, spec.root)) return null;
  const root = spec.elements[spec.root];
  if (root?.type !== 'ChiefOfStaffProposalCard' ||
      (root.children !== undefined && (!Array.isArray(root.children) || root.children.length !== 0)) ||
      !isText(root.props?.title) || !root.props.title.trim() ||
      !isText(root.props?.summary) || !root.props.summary.trim()) return null;
  const card = renderCard(document, spec);
  return card.dataset.cardType === 'ChiefOfStaffProposalCard' ? card : null;
}

function mountChiefOfStaff(document, { renderCard, request, authFailure, onOpen, onExecuted }) {
  const view = document.defaultView;
  const byId = (id) => document.getElementById(id);
  const sidebar = byId('chief-sidebar');
  const toggle = byId('chief-toggle');
  const history = byId('chief-history');
  const form = byId('chief-form');
  const input = byId('chief-message');
  const voice = byId('chief-voice');
  const discard = byId('chief-discard');
  const send = byId('chief-send');
  const status = byId('chief-status');
  const cards = new Map();
  let session;
  let threadId;
  let sending = false;
  let capture;
  let stopRecording;
  let audio;
  let previousChat;
  let buildSummaryKey;

  function node(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
  }

  function say(text, error = false) {
    status.classList.toggle('arca-error', error);
    status.textContent = text;
  }

  function add(child) {
    history.append(child);
    history.scrollTop = history.scrollHeight;
  }

  function message(author, text) {
    const entry = node('p', 'chief-message', text);
    entry.dataset.author = author;
    entry.setAttribute('aria-label', author === 'operator' ? 'Você' : 'Doctor');
    add(entry);
  }

  function updateComposer() {
    input.disabled = sending;
    send.disabled = sending || Boolean(capture) || !(input.value.trim() || audio);
    voice.disabled = sending || Boolean(audio) || (Boolean(capture) && !stopRecording);
    voice.textContent = stopRecording ? 'Parar gravação' : 'Gravar áudio';
    voice.setAttribute('aria-pressed', String(Boolean(stopRecording)));
    discard.hidden = !audio;
    discard.disabled = sending;
    form.setAttribute('aria-busy', String(sending));
  }

  function cancelCapture() {
    if (!capture) return;
    capture.abort();
    capture = stopRecording = undefined;
    say('');
    updateComposer();
  }

  function open() {
    if (!session) return;
    onOpen();
    sidebar.hidden = false;
    toggle.setAttribute('aria-expanded', 'true');
    byId('chief-title').focus();
  }

  function collapse(restoreFocus = true) {
    if (sidebar.hidden) return;
    sidebar.hidden = true;
    toggle.setAttribute('aria-expanded', 'false');
    cancelCapture();
    if (restoreFocus) toggle.focus();
  }

  function isSessionFailure(error) {
    return (error.status === 401 || (error.status === 403 && error.code === 'Forbidden')) && authFailure(error);
  }

  function showProposal(proposal, resumeId, card = proposalCard(document, renderCard, proposal, resumeId)) {
    if (!card) {
      const previous = cards.get(proposal?.id);
      previous?.remove();
      cards.delete(proposal?.id);
      add(node('p', 'arca-card arca-error', 'O cartão da proposta é inválido ou incompatível.'));
      return;
    }

    const { id, kind, state, overrideBelowCost } = proposal;
    const expired = () => Date.parse(proposal.expiresAt) <= Date.now();
    const controls = node('div', 'chief-controls');
    const receipt = node('p', 'arca-muted');
    receipt.setAttribute('role', 'status');
    receipt.tabIndex = -1;
    if (overrideBelowCost) card.append(node('p', 'chief-warning', chiefOverrideWarning));
    card.append(controls);

    if (state === 'read_only') {
      receipt.textContent = kind === 'pricing_margin' ? 'Simulação de preços · Somente leitura' : 'Somente leitura';
    } else if (state === 'expired' || (state !== 'executed' && expired())) {
      receipt.textContent = 'Esta proposta expirou. Solicite uma nova proposta.';
    } else if (state === 'executed') {
      receipt.textContent = 'Execução registrada.';
    } else if (state === 'signature_required') {
      const href = trustedHttpsHref(proposal.stepUpUrl, AUTOMAGIK_ID_ORIGIN);
      if (href) {
        const sign = node('a', 'arca-button arca-button-small arca-button-primary', 'Assinar com Automagik ID');
        sign.href = href;
        sign.rel = 'noreferrer';
        sign.addEventListener('click', (event) => {
          if (!expired()) return;
          event.preventDefault();
          sign.remove();
          receipt.textContent = 'Esta proposta expirou. Solicite uma nova proposta.';
          receipt.focus();
        });
        controls.append(sign);
        receipt.textContent = 'Aguardando assinatura do operador.';
      } else {
        receipt.textContent = 'O link de assinatura está indisponível.';
      }
    } else {
      const execute = node('button', 'arca-button arca-button-small arca-button-primary', chiefOperations.get(kind));
      execute.type = 'button';
      const override = node('input');
      override.type = 'checkbox';
      if (overrideBelowCost) {
        const confirm = node('label', 'check chief-override');
        confirm.append(override, node('span', '', 'Confirmo a publicação abaixo do custo.'));
        controls.append(confirm);
        execute.disabled = true;
        override.addEventListener('change', () => { execute.disabled = !override.checked; });
      }
      const { signal } = session;
      let key;
      let submitting = false;
      execute.addEventListener('click', async () => {
        if (signal.aborted || submitting || !execute.isConnected || (overrideBelowCost && !override.checked)) return;
        if (expired()) {
          controls.replaceChildren(receipt);
          receipt.textContent = 'Esta proposta expirou. Solicite uma nova proposta.';
          receipt.focus();
          return;
        }
        submitting = execute.disabled = override.disabled = true;
        receipt.textContent = 'Registrando execução…';
        try {
          key ??= view.crypto.randomUUID();
          const body = { proposalId: id };
          if (overrideBelowCost) body.overrideBelowCost = true;
          const result = await request('chief-of-staff/execute', { body, idempotencyKey: key, signal });
          if (signal.aborted) return;
          if (result?.accepted !== true) throw new Error('Invalid execution acknowledgement');
          controls.replaceChildren(receipt);
          receipt.textContent = 'Execução registrada.';
          receipt.focus();
          onExecuted();
        } catch (error) {
          if (signal.aborted || isSessionFailure(error)) return;
          if ([403, 409, 410].includes(error.status)) {
            controls.replaceChildren(receipt);
            receipt.textContent = error.code === 'OverrideBelowCost'
              ? chiefOverrideWarning + ' Solicite e assine uma nova proposta.'
              : 'A proposta não pode ser executada. Solicite uma nova proposta.';
          } else {
            receipt.textContent = 'Não foi possível confirmar a execução. Tente novamente.';
            submitting = execute.disabled = override.disabled = false;
          }
          receipt.focus();
        }
      });
      controls.append(execute);
      receipt.textContent = 'Assinatura do operador verificada.';
    }
    controls.append(receipt);
    const previous = cards.get(id);
    if (previous) previous.replaceWith(card);
    else add(card);
    cards.set(id, card);
  }

  async function sendMessage(event) {
    event.preventDefault();
    const text = input.value.trim();
    const attachment = audio;
    if (!session || sidebar.hidden || sending || capture || (!text && !attachment)) return;
    const { signal } = session;
    sending = true;
    updateComposer();
    say('Enviando mensagem…');
    try {
      if (previousChat?.text !== text || previousChat.attachment !== attachment) {
        previousChat = { text, attachment, key: view.crypto.randomUUID() };
      }
      const body = {};
      if (threadId) body.threadId = threadId;
      if (text) body.message = text;
      if (attachment) body.audio = await encodeChiefAudio(view, attachment);
      if (signal.aborted) return;
      const result = await request('chief-of-staff/chat', { body, idempotencyKey: previousChat.key, signal });
      if (signal.aborted) return;
      if (!chiefId(result?.threadId) || (threadId && result.threadId !== threadId) || !isText(result.message)) {
        throw new Error('Invalid chat response');
      }
      threadId = result.threadId;
      previousChat = audio = undefined;
      input.value = '';
      message('operator', [text, attachment ? 'Mensagem de voz' : ''].filter(Boolean).join('\n'));
      if (result.message) message('doctor', result.message);
      if (Object.hasOwn(result, 'proposal')) showProposal(result.proposal);
      say('');
    } catch (error) {
      if (!signal.aborted && !isSessionFailure(error)) say('Não foi possível enviar. Tente novamente.', true);
    } finally {
      if (!signal.aborted) {
        sending = false;
        updateComposer();
        if (!sidebar.hidden && document.activeElement === document.body) input.focus();
      }
    }
  }

  async function runBuildInPublic() {
    if (!session) return;
    open();
    if (sending || capture) return;
    const { signal } = session;
    sending = true;
    updateComposer();
    say('Gerando resumo semanal…');
    try {
      buildSummaryKey ??= view.crypto.randomUUID();
      const body = { action: chiefBuildInPublic };
      const result = await request('chief-of-staff/chat', { body, idempotencyKey: buildSummaryKey, signal });
      if (signal.aborted) return;
      const proposal = result?.proposal;
      const card = proposal?.kind === chiefBuildInPublic && proposalCard(document, renderCard, proposal);
      if (!card) throw new Error('Invalid weekly summary');
      buildSummaryKey = undefined;
      showProposal(proposal, undefined, card);
      say('');
    } catch (error) {
      if (!signal.aborted && !isSessionFailure(error)) {
        say('Não foi possível gerar o resumo. Tente novamente.', true);
      }
    } finally {
      if (!signal.aborted) {
        sending = false;
        updateComposer();
      }
    }
  }

  async function toggleVoice() {
    if (stopRecording) return stopRecording();
    if (capture || !session || sidebar.hidden || sending || audio) return;
    capture = new AbortController();
    const { signal } = capture;
    updateComposer();
    say('Aguardando acesso ao microfone…');
    try {
      const recording = await recordChiefAudio(view, signal, (stop) => {
        stopRecording = stop;
        say('Gravando… até 30 segundos.');
        updateComposer();
      });
      if (!signal.aborted) {
        audio = recording;
        say('Áudio pronto para enviar.');
      }
    } catch (error) {
      if (!signal.aborted) say(error.message, true);
    } finally {
      if (!signal.aborted) {
        capture = stopRecording = undefined;
        updateComposer();
      }
    }
  }

  async function resume(id, signal) {
    sending = true;
    updateComposer();
    say('Consultando a assinatura…');
    try {
      const result = await request('chief-of-staff/proposals/' + id, { signal });
      if (signal.aborted) return;
      if (!chiefId(result?.threadId)) throw new Error('Invalid proposal response');
      if (!threadId) threadId = result.threadId;
      showProposal(result.proposal, id);
      say('');
    } catch (error) {
      if (!signal.aborted && !isSessionFailure(error)) {
        say('Não foi possível consultar esta assinatura. Recarregue a página para tentar novamente.', true);
      }
    } finally {
      if (!signal.aborted) {
        sending = false;
        updateComposer();
      }
    }
  }

  toggle.addEventListener('click', () => sidebar.hidden ? open() : collapse());
  byId('chief-close').addEventListener('click', () => collapse());
  sidebar.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') collapse();
  });
  input.addEventListener('input', updateComposer);
  form.addEventListener('submit', sendMessage);
  voice.addEventListener('click', toggleVoice);
  discard.addEventListener('click', () => {
    audio = undefined;
    say('');
    updateComposer();
    voice.focus();
  });
  view.addEventListener('pagehide', cancelCapture);
  updateComposer();
  return {
    collapse,
    runBuildInPublic,
    enable() {
      if (session) return;
      session = new AbortController();
      toggle.hidden = false;
      const values = new URLSearchParams(view.location.search).getAll('chiefProposal');
      if (values.length === 1 && chiefId(values[0])) {
        open();
        void resume(values[0], session.signal);
      }
    },
    disable() {
      collapse(false);
      session?.abort();
      session = threadId = audio = previousChat = undefined;
      buildSummaryKey = undefined;
      sending = false;
      input.value = '';
      history.replaceChildren();
      cards.clear();
      toggle.hidden = true;
      say('');
      updateComposer();
    },
  };
}
