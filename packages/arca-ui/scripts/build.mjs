import { createHash } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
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

for (const target of ['self-hosted', 'invitee']) {
  for (const name of ['index.html', 'app.css']) {
    files.set(target + '/' + name, Buffer.from(readSource(target + '/' + name)));
  }
  const bundle = ['theme.js', 'json-render.js', target + '/app.js'].map(readSource);
  if (target === 'self-hosted') bundle.push('mountOnboarding(document, { installTheme, renderCard });\n');
  files.set(target + '/app.js', Buffer.from(bundle.join('\n')));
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

function syncDist() {
  const expected = new Set(files.keys());
  const folders = new Set([...expected].flatMap((path) => {
    const parts = path.split('/');
    return parts.slice(0, -1).map((_, index) => parts.slice(0, index + 1).join('/'));
  }));
  const distEntry = packageFile('dist');
  const root = lstatSync(distEntry, { throwIfNoEntry: false });
  if (check && !root) return ['Missing dist/'];
  if (check && !root.isDirectory()) return ['Expected a directory at dist/'];
  if (root && !root.isDirectory()) rmSync(distEntry, { force: true });
  const issues = [];

  function visit(folder, prefix = '') {
    for (const entry of readdirSync(folder, { withFileTypes: true })) {
      const path = prefix + entry.name;
      const target = new URL(encodeURIComponent(entry.name), folder);
      if (entry.isDirectory() && folders.has(path)) {
        visit(new URL(target.href + '/'), path + '/');
      } else if (!entry.isFile() || !expected.delete(path)) {
        if (check) issues.push('Unexpected ' + path);
        else rmSync(target, { recursive: true, force: true });
      } else if (!readFileSync(target).equals(files.get(path))) {
        if (check) issues.push('Changed ' + path);
        else writeFileSync(target, files.get(path));
      }
    }
  }

  if (root?.isDirectory()) visit(dist);
  for (const path of expected) {
    if (check) {
      issues.push('Missing ' + path);
    } else {
      const target = fileURLToPath(new URL(path, dist));
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, files.get(path));
    }
  }
  return issues.sort();
}

const issues = syncDist();
if (check) {
  if (issues.length) {
    console.error(issues.join('\n'));
    process.exitCode = 1;
  } else {
    console.log('Verified ' + manifest.length + ' assets and manifest.sha256');
  }
} else {
  console.log('Built ' + manifest.length + ' assets and manifest.sha256');
}
