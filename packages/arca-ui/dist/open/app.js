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

const openNumber = new Intl.NumberFormat('pt-BR', { maximumFractionDigits: 6 });
const openPercent = new Intl.NumberFormat('pt-BR', { style: 'percent', maximumFractionDigits: 2 });
const irPath = /^\/ir\/[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/;

function isInvestorPath(path) {
  return path.length <= '/ir/'.length + 2048 && irPath.test(path);
}

function openCount(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function openRatio(value) {
  return Number.isFinite(value) && value >= 0;
}

export function publicMetrics(data) {
  const online = data?.nodes?.online;
  const total = data?.nodes?.total;
  const vcpu = data?.capacity?.vcpu;
  const breakEvenPercent = data?.sustainability?.breakEvenPercent;
  const partnerNodes = data?.circuit?.partnerNodes;
  const partnerVcpu = data?.circuit?.partnerVcpu;
  if (![online, total, vcpu, partnerNodes, partnerVcpu].every(openCount) ||
      online > total || partnerNodes > total || partnerVcpu > vcpu || !openRatio(breakEvenPercent)) {
    throw new Error('Invalid public metrics');
  }
  return { online, total, vcpu, breakEvenPercent, partnerNodes, partnerVcpu };
}

async function fetchOpenData(path, signal) {
  return fetch(path, {
    credentials: 'omit',
    cache: 'no-store',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    headers: { Accept: 'application/json' },
    signal,
  });
}

async function loadPublicMetrics(signal) {
  const response = await fetchOpenData('/open.json', signal);
  if (!response.ok) throw new Error('Public metrics unavailable');
  const data = await response.json();
  return data === null ? null : publicMetrics(data);
}

function openElement(document, tag, text, className) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function openStats(document, fields) {
  const stats = openElement(document, 'dl', undefined, 'open-stats');
  for (const [label, value, detail] of fields) {
    const item = openElement(document, 'div', undefined, 'open-stat');
    item.append(openElement(document, 'dt', label), openElement(document, 'dd', value, 'open-stat-value'));
    if (detail) item.append(openElement(document, 'dd', detail, 'arca-muted'));
    stats.append(item);
  }
  return stats;
}

function renderPublicMetrics(document, metrics) {
  const { online, total, vcpu, breakEvenPercent, partnerNodes, partnerVcpu } = metrics;
  const grid = openElement(document, 'div', undefined, 'open-metrics');
  const infrastructure = openSection(document, 'Infraestrutura', openStats(document, [
    ['Nós online', openNumber.format(online), 'de ' + openNumber.format(total) + ' no total'],
    ['Capacidade de processamento', openNumber.format(vcpu) + ' vCPUs', 'Processadores virtuais'],
  ]));
  const sustainability = openStats(document, [
    ['Cobertura dos custos', openPercent.format(breakEvenPercent / 100)],
  ]);
  const progress = openElement(document, 'progress', undefined, 'arca-card-progress');
  progress.max = 100;
  progress.value = Math.min(100, breakEvenPercent);
  progress.setAttribute('aria-label', 'Progresso até cobrir os custos');
  const collaboration = openSection(document, 'Circuito colaborativo', openStats(document, [
    ['Nós de parceiros', openNumber.format(partnerNodes)],
    ['Capacidade cedida por parceiros', openNumber.format(partnerVcpu) + ' vCPUs'],
  ]));
  grid.append(infrastructure, openSection(document, 'Sustentabilidade financeira', sustainability, progress,
    openElement(document, 'p', 'Em 100%, a receita cobre os custos da operação.', 'arca-muted')), collaboration);
  return grid;
}

function openSection(document, label, ...children) {
  const section = openElement(document, 'section', undefined, 'arca-card open-section');
  section.append(openElement(document, 'h2', label, 'arca-card-title'), ...children);
  return section;
}

function mountOpen(document, { installTheme }) {
  const view = document.defaultView;
  const title = document.getElementById('open-title');
  const description = document.getElementById('open-description');
  const status = document.getElementById('open-status');
  const content = document.getElementById('open-content');
  const { pathname } = view.location;
  const investor = pathname === '/ir' || pathname.startsWith('/ir/');
  let read;

  installTheme(document.documentElement, document.getElementById('open-theme'));
  if (investor) {
    document.title = 'Arca · Sala de investidores';
    title.textContent = 'Sala de investidores';
    description.textContent = 'Veja os custos operacionais, a receita recorrente anual e os indicadores públicos da Arca.';
  }

  function showState(heading, message, retry = false) {
    const state = openSection(document, heading, openElement(document, 'p', message));
    state.classList.add('open-state');
    if (retry) {
      const button = openElement(document, 'button', 'Tentar novamente', 'arca-button arca-button-small');
      button.type = 'button';
      button.addEventListener('click', () => void load());
      state.append(button);
    } else if (investor) {
      const link = openElement(document, 'a', 'Ir para Transparência', 'arca-button arca-button-small');
      link.href = '/open';
      link.rel = 'noreferrer';
      state.append(link);
      description.hidden = true;
    }
    status.textContent = heading;
    status.classList.add('open-announcement');
    content.replaceChildren(state);
  }

  function denyAccess() {
    showState('Acesso negado', 'Este link expirou, foi revogado ou é inválido. Solicite um novo link a quem compartilhou o acesso.');
  }

  async function load() {
    read?.abort();
    read = new AbortController();
    const { signal } = read;
    status.classList.remove('open-announcement');
    status.textContent = 'Carregando dados…';
    content.replaceChildren();
    content.setAttribute('aria-busy', 'true');
    try {
      if (!investor) {
        const metrics = await loadPublicMetrics(signal);
        if (signal.aborted) return;
        if (metrics === null) {
          showState('Indicadores indisponíveis', 'Ainda não há dados para publicar.', true);
          return;
        }
        content.append(renderPublicMetrics(document, metrics));
      } else {
        if (!isInvestorPath(pathname)) return denyAccess();
        const response = await fetchOpenData(pathname + '/data.json', signal);
        if (signal.aborted) return;
        if (response.status === 403) return denyAccess();
        if (!response.ok) throw new Error('Investor metrics unavailable');
        const { data } = await response.json();
        if (signal.aborted) return;
        const metrics = publicMetrics(data?.public);
        const { currency, opexMinor, arrMinor } = data?.finance ?? {};
        if (!['BRL', 'USD'].includes(currency) || !openCount(opexMinor) || !openCount(arrMinor)) {
          throw new Error('Invalid investor metrics');
        }
        const amount = new Intl.NumberFormat('pt-BR', { style: 'currency', currency });
        const finance = openSection(document, 'Visão financeira', openStats(document, [
          ['Opex real', amount.format(opexMinor / 100), 'Custos operacionais dos últimos 30 dias'],
          ['ARR', amount.format(arrMinor / 100), 'Receita recorrente anual'],
        ]));
        finance.classList.add('open-finance');
        description.hidden = false;
        content.append(finance, renderPublicMetrics(document, metrics));
      }
      status.textContent = '';
    } catch {
      if (!signal.aborted) showState('Falha ao carregar', 'Os dados estão indisponíveis no momento. Tente novamente.', true);
    } finally {
      if (!signal.aborted) content.setAttribute('aria-busy', 'false');
    }
  }

  if (investor) {
    view.addEventListener('pagehide', () => {
      read?.abort();
      content.replaceChildren();
    });
    view.addEventListener('pageshow', (event) => {
      if (event.persisted) void load();
    });
  }
  void load();
}

mountOpen(document, { installTheme });
