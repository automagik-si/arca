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
