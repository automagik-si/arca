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
