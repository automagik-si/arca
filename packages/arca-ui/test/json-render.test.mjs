import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { renderCard } from '../src/json-render.js';
import { resolveTheme } from '../src/theme.js';

class Element {
  constructor(tagName) {
    this.tagName = tagName;
    this.children = [];
    this.dataset = {};
    this.attributes = {};
    this.text = '';
  }
  append(...children) { this.children.push(...children); }
  setAttribute(name, value) { this.attributes[name] = value; }
  set textContent(value) { this.text = value; }
  get textContent() { return this.text + this.children.map((child) => child.textContent).join(' '); }
  set innerHTML(_) { assert.fail('Card content must use text nodes'); }
}

const dom = { createElement: (tag) => new Element(tag) };
const spec = (type, props = {}, children) => ({
  root: 'card',
  elements: { card: { type, props, ...(children === undefined ? {} : { children }) } },
});

const examples = [
  ['InstallProgressCard', { progress: 42, status: 'Downloading' }, '42%'],
  ['ApprovalCard', { action: 'Restart service', status: 'Pending' }, 'Restart service'],
  ['FamilyMenuCard', { items: ['Arca', 'Genie'] }, 'Genie'],
  ['ProjectStatsCard', { stats: [{ label: 'Services', value: 3 }] }, 'Services 3'],
  ['ServiceActionCard', { service: 'Scheduler', action: 'Restart' }, 'Scheduler'],
  ['ChiefOfStaffProposalCard', { proposal: 'Create a workspace' }, 'Create a workspace'],
  ['ErrorRecoveryCard', { error: 'Unavailable', recovery: 'Try again' }, 'Try again'],
  ['OpenProductCard', { product: 'Canvas', label: 'Open Canvas' }, 'Open Canvas'],
];

for (const [type, props, text] of examples) {
  test('renders ' + type, () => {
    const card = renderCard(dom, spec(type, { ...props, title: 'Example card' }));
    assert.equal(card.tagName, 'article');
    assert.equal(card.dataset.cardType, type);
    assert.equal(card.children[0].textContent, 'Example card');
    assert.ok(card.textContent.includes(text));
    if (type === 'InstallProgressCard') {
      const meter = card.children.find((child) => child.tagName === 'progress');
      assert.equal(meter.value, 42);
      assert.equal(meter.max, 100);
    }
    if (type === 'OpenProductCard') {
      assert.deepEqual(card.children.map((child) => child.tagName), ['h3', 'p', 'p']);
    }
  });
}

test('fails closed for unknown and malformed cards', () => {
  for (const input of [
    null, [], { root: 'toString', elements: {} },
    spec('toString'),
    spec('UnknownCard'),
    spec('ApprovalCard', null),
    spec('InstallProgressCard', { progress: '42' }),
    spec('ProjectStatsCard', { stats: [{ label: 'Services', value: [], extra: 3 }] }),
    spec('ServiceActionCard', { onclick: 'doSomething' }),
    spec('OpenProductCard', { url: '/other' }),
    spec('ApprovalCard', {}, 'child'),
    { root: 'card', elements: { card: { type: 'ApprovalCard', props: {}, on: { press: 'approve' } } } },
  ]) {
    const result = renderCard(dom, input);
    assert.equal(result.tagName, 'p');
    assert.equal(result.textContent, 'Card unavailable.');
    assert.equal(result.children.length, 0);
  }
});

test('treats markup as text in known cards and fallbacks', () => {
  const markup = '<script>document.title="changed"</script><img src="missing" onerror="doSomething()">';
  const safeCard = renderCard(dom, spec('ApprovalCard', { summary: markup }));
  assert.equal(safeCard.children[1].tagName, 'p');
  assert.equal(safeCard.children[1].textContent, markup);
  const fallback = renderCard(dom, spec('UnknownCard', { summary: markup }));
  assert.equal(fallback.textContent, markup);
  assert.equal(fallback.children.length, 0);
});

test('renders valid children and bounds cyclic or missing children', () => {
  const input = spec('ServiceActionCard', {}, ['child', 'card', 'missing']);
  input.elements.child = { type: 'ApprovalCard', props: { title: 'Nested approval' } };
  const root = renderCard(dom, input);
  assert.equal(root.children[1].dataset.cardType, 'ApprovalCard');
  assert.equal(root.children[2].textContent, 'Card unavailable.');
  assert.equal(root.children[3].textContent, 'Card unavailable.');
});

test('resolves a valid override or follows the system theme', () => {
  assert.equal(resolveTheme('light', true), 'light');
  assert.equal(resolveTheme('dark', false), 'dark');
  assert.equal(resolveTheme('invalid', true), 'dark');
  assert.equal(resolveTheme(null, false), 'light');
});

test('builds a deterministic manifest and rejects missing, extra, and changed files', (t) => {
  const source = fileURLToPath(new URL('../', import.meta.url));
  const root = mkdtempSync(join(source, 'node_modules', 'bundle-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const copy = join(root, 'packages', 'arca-ui');
  for (const path of ['scripts', 'src', 'assets']) {
    cpSync(join(source, path), join(copy, path), { recursive: true });
  }
  for (const path of ['fonts', 'tokens/tokens.css', 'logo/svg/triskle-three-colours.svg']) {
    const dest = join(root, 'docs', 'brand', path);
    mkdirSync(dirname(dest), { recursive: true });
    cpSync(join(source, '../../docs/brand', path), dest, { recursive: true });
  }

  const run = (...args) => spawnSync(process.execPath, [join(copy, 'scripts/build.mjs'), ...args], {
    cwd: copy, encoding: 'utf8',
  });
  const dist = join(copy, 'dist');
  const manifestPath = join(dist, 'manifest.sha256');
  const readManifest = () => readFileSync(manifestPath, 'utf8');
  const ok = (...args) => {
    const result = run(...args);
    assert.equal(result.status, 0, result.stderr);
  };

  ok();
  const first = readManifest();
  ok();
  assert.equal(readManifest(), first);
  ok('--check');

  const paths = readdirSync(dist, { withFileTypes: true, recursive: true })
    .filter((path) => path.isFile() && path.name !== 'manifest.sha256')
    .map((entry) => relative(dist, join(entry.parentPath, entry.name)).split('\\').join('/'))
    .sort();
  assert.equal(first, paths.map((path) =>
    createHash('sha256').update(readFileSync(join(dist, path))).digest('hex') + '  ' + path + '\n',
  ).join(''));

  const brandTokens = readFileSync(join(root, 'docs/brand/tokens/tokens.css'), 'utf8');
  const builtTokens = readFileSync(join(dist, 'shared/tokens.css'), 'utf8');
  assert.equal(
    builtTokens.replaceAll(/url\("[^"]+"\)/g, 'url("")'),
    brandTokens.replaceAll(/url\("[^"]+"\)/g, 'url("")'),
  );
  assert.deepEqual([...builtTokens.matchAll(/url\("([^"]+)"\)/g)].map((match) => match[1]), [
    '/shared/fonts/fredoka-latin.woff2', '/shared/fonts/dm-sans-latin.woff2',
  ]);

  writeFileSync(join(dist, 'self-hosted/app.js'), 'changed');
  writeFileSync(join(dist, 'extra.txt'), 'extra');
  rmSync(join(dist, 'self-hosted/index.html'));
  writeFileSync(manifestPath, '');
  const drift = run('--check');
  assert.equal(drift.status, 1);
  assert.match(drift.stderr, /Changed self-hosted\/app\.js/);
  assert.match(drift.stderr, /Missing self-hosted\/index\.html/);
  assert.match(drift.stderr, /Unexpected extra\.txt/);
  assert.match(drift.stderr, /Changed manifest\.sha256/);
  ok();
  ok('--check');
});
