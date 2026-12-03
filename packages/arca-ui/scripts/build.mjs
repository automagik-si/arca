import { createHash } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const packageFile = (path) => new URL('../' + path, import.meta.url);
const brandFile = (path) => packageFile('../../docs/brand/' + path);
const readSource = (path) => readFileSync(packageFile('src/' + path), 'utf8');
const dist = packageFile('dist/');
const check = process.argv[2] === '--check';

if (process.argv.length !== (check ? 3 : 2)) {
  throw new Error('Usage: node scripts/build.mjs [--check]');
}

const fontFiles = new Map();
for (const folder of [brandFile('fonts/'), packageFile('assets/fonts/')]) {
  for (const name of readdirSync(folder)) {
    if (/\.woff2$|^OFL-.*\.txt$/.test(name)) {
      if (fontFiles.has(name)) throw new Error('Duplicate font asset: ' + name);
      const contents = readFileSync(new URL(name, folder));
      fontFiles.set(name, name.endsWith('.txt')
        ? Buffer.from(contents.toString('utf8').replace(/[ 	]+$/gm, ''))
        : contents);
    }
  }
}

const tokens = readFileSync(brandFile('tokens/tokens.css'), 'utf8').replace(
  /url\("(?:[^"]*\/)?([^"/]+\.woff2)"\)/g,
  (_, name) => {
    if (!fontFiles.has(name)) throw new Error('Missing brand font: ' + name);
    return 'url("/shared/fonts/' + name + '")';
  },
);

const files = new Map([
  ['shared/tokens.css', Buffer.from(tokens)],
  ['shared/arca-ds.css', Buffer.from(readSource('arca-ds.css'))],
  ['shared/logos/triskle-three-colours.svg', readFileSync(brandFile('logo/svg/triskle-three-colours.svg'))],
]);

for (const [bundle, entry, dependencies = ['theme.js', 'json-render.js']] of [
  ['admin', 'mountAdmin(document, { installTheme, renderCard, mountChiefOfStaff, createAdminEconomy });', [
    'theme.js', 'json-render.js', 'trusted-url.js', 'admin/chief-of-staff/voice.js', 'admin/chief-of-staff/app.js',
    'open/metrics.js', 'admin/economy/app.js',
  ]],
  ['self-hosted', 'mountOnboarding(document, { installTheme, renderCard });'],
  ['canvas', 'mountCanvas(document, { installTheme, renderCard });'],
  ['invitee'],
  ['ap', 'mountApproval(document, { installTheme });', ['theme.js', 'trusted-url.js']],
  ['open', 'mountOpen(document, { installTheme });', ['theme.js', 'open/metrics.js']],
]) {
  for (const name of ['index.html', 'app.css']) {
    const path = bundle + '/' + name;
    files.set(path, Buffer.from(readSource(path)));
  }
  const script = bundle + '/app.js';
  const parts = [...dependencies, script].map(readSource);
  if (entry) parts.push(entry + '\n');
  files.set(script, Buffer.from(parts.join('\n')));
}

for (const [name, contents] of fontFiles) files.set('shared/fonts/' + name, contents);

for (const name of [
  'arca-ark-horizontal.svg', 'favicon.svg', 'favicon-32.png', 'apple-touch-icon-180.png',
  'arca-ark-flight.js', 'arca-ark-splash.js',
]) {
  files.set('shared/arca-ark/' + name, readFileSync(packageFile('assets/arca-ark/' + name)));
}

const manifest = [...files.keys()].sort().map((path) => {
  const digest = createHash('sha256').update(files.get(path)).digest('hex');
  return digest + '  ' + path + '\n';
});
files.set('manifest.sha256', Buffer.from(manifest.join('')));

function checkDist(repair = false) {
  const expected = new Set(files.keys());
  const folders = new Set([...expected].flatMap((path) => {
    const parts = path.split('/');
    return parts.slice(0, -1).map((_, index) => parts.slice(0, index + 1).join('/'));
  }));
  const root = lstatSync(dist, { throwIfNoEntry: false });
  if (!root) return ['Missing dist/'];
  if (!root.isDirectory()) return ['Expected a directory at dist/'];
  const issues = [];

  function visit(folder, prefix = '') {
    for (const entry of readdirSync(folder, { withFileTypes: true })) {
      const path = prefix + entry.name;
      if (entry.isDirectory() && folders.has(path)) {
        visit(new URL(entry.name + '/', folder), path + '/');
      } else if (!entry.isFile() || !expected.delete(path)) {
        issues.push('Unexpected ' + path);
        if (repair) rmSync(join(fileURLToPath(folder), entry.name), { recursive: true });
      } else if (!readFileSync(new URL(path, dist)).equals(files.get(path))) {
        issues.push('Changed ' + path);
        if (repair) writeAsset(path);
      }
    }
  }

  visit(dist);
  for (const path of expected) {
    issues.push('Missing ' + path);
    if (repair) writeAsset(path);
  }
  return issues.sort();
}

function writeAsset(path) {
  const target = fileURLToPath(new URL(path, dist));
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, files.get(path));
}

if (check) {
  const issues = checkDist();
  if (issues.length) {
    console.error(issues.join('\n'));
    process.exitCode = 1;
  } else {
    console.log('Verified ' + manifest.length + ' assets and manifest.sha256');
  }
} else {
  const root = lstatSync(dist, { throwIfNoEntry: false });
  if (root?.isDirectory()) {
    checkDist(true);
  } else {
    if (root) rmSync(dist);
    for (const path of files.keys()) writeAsset(path);
  }
  console.log('Built ' + manifest.length + ' assets and manifest.sha256');
}
