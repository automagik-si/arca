const circuitPath = 'economy/circuit';
const investorLinksPath = 'investor-links';
const circuitRefreshMs = 15_000;

export function investorHref(value, origin) {
  if (!origin.startsWith('https://')) return null;
  const href = trustedHttpsHref(value, origin);
  return href && isInvestorPath(value.slice(origin.length)) && href === value ? href : null;
}

function investorLinkRecord(data) {
  if (typeof data?.id !== 'string' || !/^[A-Za-z0-9]/.test(data.id) ||
      data.id.length > 128 || /[^A-Za-z0-9_-]/.test(data.id) ||
      !['active', 'expired', 'revoked'].includes(data.status) ||
      typeof data.expiresAt !== 'string' ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(data.expiresAt) ||
      !Number.isFinite(Date.parse(data.expiresAt))) {
    throw new Error('Invalid investor link metadata');
  }
  return { id: data.id, expiresAt: data.expiresAt, status: data.status, url: data.url };
}

function createAdminEconomy(document, ui) {
  const view = document.defaultView;
  const { node, wrap, panel, empty, loading, button, primary, field, select, badge, table, meter,
    authFailure, notice, openDetails, closeDetails, modalForm, request, mutation } = ui;

  function circuitSnapshot(data) {
    if (data === null) return empty('Ainda não há dados do circuito.');
    const { currency, costPerVcpuMinor, partnerNodes, partnerVcpu, partnerCostDeltaMinor, breakEvenPercent } = data;
    const allocations = [
      ['Crédito Cloud', data.revenueSplit?.cloudCredit],
      ['Repasse em dinheiro', data.revenueSplit?.payout],
      ['Fundo de expansão', data.revenueSplit?.expansionFund],
    ];
    if (!['BRL', 'USD'].includes(currency) || ![costPerVcpuMinor, partnerNodes, partnerVcpu].every(openCount) ||
        !Number.isSafeInteger(partnerCostDeltaMinor) || !openRatio(breakEvenPercent) ||
        allocations.some(([, share]) => !openCount(share?.amountMinor) || !openRatio(share.percent) || share.percent > 100)) {
      throw new Error('Invalid circuit metrics');
    }
    const kpis = [
      ['Custo por vCPU', money(costPerVcpuMinor, currency), 'Por mês'],
      ['Nós parceiros', openNumber.format(partnerNodes), openNumber.format(partnerVcpu) + ' vCPUs de parceiros'],
      ['Impacto dos parceiros no custo por vCPU', money(partnerCostDeltaMinor, currency), 'Variação mensal'],
      ['Cobertura dos custos', percent(breakEvenPercent), 'Meta de equilíbrio em 100%'],
    ];
    const metrics = wrap('dl', 'metrics', kpis.map(([label, value, note]) =>
      wrap('div', 'metric', [node('dt', '', label), node('dd', 'metric-value', value), node('dd', 'metric-note', note)])));
    const split = panel('Distribuição da receita', ...allocations.map(([label, share]) => wrap('div', '', [
      wrap('div', 'panel-heading', [node('span', '', label),
        node('strong', 'numeric', money(share.amountMinor, currency) + ' · ' + percent(share.percent))]),
      meter(label, share.percent),
    ])));
    return wrap('div', 'content', [metrics, split, panel('Progresso até o equilíbrio',
      node('p', 'arca-muted', percent(breakEvenPercent) + ' dos custos cobertos pela receita.'),
      meter('Progresso até o equilíbrio', breakEvenPercent))]);
  }

  function circuit(data, signal) {
    const snapshot = wrap('div', 'content', [circuitSnapshot(data)]);
    const status = node('p', 'arca-error');
    status.setAttribute('role', 'status');
    let timer;
    async function refresh() {
      try {
        const result = await request(circuitPath, { signal });
        if (signal.aborted) return;
        snapshot.replaceChildren(circuitSnapshot(result));
        status.textContent = '';
      } catch (error) {
        if (!signal.aborted && !authFailure(error)) {
          status.textContent = 'Não foi possível atualizar o circuito. Exibindo a última leitura.';
        }
      } finally {
        if (!signal.aborted) timer = view.setTimeout(refresh, circuitRefreshMs);
      }
    }
    timer = view.setTimeout(refresh, circuitRefreshMs);
    signal.addEventListener('abort', () => view.clearTimeout(timer), { once: true });
    return [status, snapshot];
  }

  async function preview(container, signal) {
    container.replaceChildren(loading('Carregando a prévia pública…'));
    try {
      const metrics = await loadPublicMetrics(signal);
      if (signal.aborted) return;
      container.replaceChildren(metrics ? renderPublicMetrics(document, metrics)
        : empty('Ainda não há dados para publicar.'));
    } catch {
      if (signal.aborted) return;
      const error = node('p', 'arca-error', 'Não foi possível carregar os indicadores públicos.');
      error.setAttribute('role', 'alert');
      container.replaceChildren(error, button('Recarregar prévia', () => void preview(container, signal)));
    }
  }

  function publicAndInvestor(data, signal) {
    const items = new Map(list(data.items).map((item) => {
      const record = investorLinkRecord(item);
      return [record.id, record];
    }));
    const previewContent = node('div', 'public-preview');
    const openLink = node('a', 'arca-button arca-button-small', 'Abrir página pública');
    openLink.href = '/open';
    openLink.rel = 'noreferrer';
    const summary = button('Gerar resumo semanal', () => ui.runBuildInPublic());
    const links = node('div');
    let expirationTimer;
    let manualCopyId;
    const expires = select([['1', '1 hora'], ['24', '24 horas'], ['168', '7 dias']]);
    expires.value = '24';
    const error = node('p', 'arca-error');
    error.setAttribute('role', 'alert');
    const issue = primary('Emitir link');
    issue.type = 'submit';
    const form = wrap('form', 'form', [field('Validade do link', expires), error, wrap('div', 'actions', [issue])]);
    let mint = mutation(investorLinksPath, { signal });

    function stateOf(item) {
      return item.status === 'active' && Date.parse(item.expiresAt) <= Date.now() ? 'expired' : item.status;
    }

    async function copy(item, trigger) {
      const url = investorHref(item.url, view.location.origin);
      if (!url || signal.aborted || stateOf(item) !== 'active') return;
      try {
        await view.navigator.clipboard.writeText(url);
        if (trigger.isConnected && stateOf(item) === 'active') notice.textContent = 'Link de investidor copiado.';
      } catch {
        if (!trigger.isConnected || stateOf(item) !== 'active') return;
        const { body, signal: detailsSignal } = openDetails('Copiar link de investidor', trigger);
        manualCopyId = item.id;
        detailsSignal.addEventListener('abort', () => { manualCopyId = undefined; }, { once: true });
        const address = Object.assign(node('textarea', '', url), { readOnly: true, rows: 2, spellcheck: false });
        body.append(node('p', 'arca-muted', 'Selecione o endereço para copiar o link.'), field('Endereço do investidor', address));
        address.focus();
        address.select();
      }
    }

    function revoke(item) {
      const remove = mutation(investorLinksPath, { method: 'DELETE', signal });
      modalForm('Revogar link de investidor',
        node('p', 'arca-muted', 'O link perderá o acesso à Sala de investidores imediatamente.'), [], 'Revogar link',
        async () => {
          const result = await remove({ id: item.id });
          if (result?.revoked !== true) throw new Error('Invalid revocation receipt');
        }, () => {
          if (signal.aborted) return;
          items.set(item.id, { ...item, status: 'revoked', url: undefined });
          notice.textContent = 'Link de investidor revogado.';
          renderLinks();
          issue.focus();
        }, true);
    }

    function renderLinks() {
      view.clearTimeout(expirationTimer);
      if (manualCopyId && stateOf(items.get(manualCopyId)) !== 'active') {
        closeDetails(false);
        issue.focus();
      }
      let nextExpiry = Infinity;
      const rows = [...items.values()].map((item) => {
        const state = stateOf(item);
        const controls = [];
        if (state === 'active') {
          nextExpiry = Math.min(nextExpiry, Date.parse(item.expiresAt));
          if (investorHref(item.url, view.location.origin)) {
            const trigger = button('Copiar link', () => void copy(item, trigger));
            controls.push(trigger);
          }
          controls.push(button('Revogar', () => revoke(item)));
        }
        return [date(item.expiresAt), badge(state), controls.length ? wrap('div', 'actions', controls) : '—'];
      });
      links.replaceChildren(table('Links de investidor', ['Expira em', 'Estado', 'Ações'], rows,
        'Nenhum link de investidor emitido.'));
      if (Number.isFinite(nextExpiry)) {
        expirationTimer = view.setTimeout(renderLinks, Math.min(2_147_483_647, Math.max(0, nextExpiry - Date.now())));
      }
    }

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (signal.aborted || issue.disabled) return;
      issue.disabled = expires.disabled = true;
      error.textContent = '';
      notice.textContent = '';
      try {
        const response = await mint({ expiresInHours: Number(expires.value) });
        if (signal.aborted) return;
        const item = investorLinkRecord(response);
        mint = mutation(investorLinksPath, { signal });
        items.set(item.id, item);
        renderLinks();
        if (stateOf(item) === 'active' && investorHref(item.url, view.location.origin)) {
          notice.textContent = 'Link de investidor emitido.';
        } else {
          error.textContent = 'O link emitido não está disponível para cópia.';
        }
      } catch (reason) {
        if (!signal.aborted && !authFailure(reason)) {
          error.textContent = 'Não foi possível confirmar a emissão. Tente novamente.';
        }
      } finally {
        issue.disabled = expires.disabled = false;
      }
    });

    renderLinks();
    signal.addEventListener('abort', () => view.clearTimeout(expirationTimer), { once: true });
    void preview(previewContent, signal);
    return [
      panel('Prévia da página pública', wrap('div', 'actions', [openLink]), previewContent),
      panel('Sala de investidores', node('p', 'arca-muted', 'Quem tiver o link pode acessar a sala até o vencimento ou a revogação.'), form, links),
      panel('Build in Public', node('p', 'arca-muted', 'Prepare com Doctor um resumo dos indicadores públicos e dos marcos da semana.'),
        wrap('div', 'actions', [summary])),
    ];
  }

  return { circuit, publicAndInvestor };
}
