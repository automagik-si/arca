import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, readFileSync, realpathSync } from 'node:fs';
import { isBuiltin } from 'node:module';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { init, parse } from 'es-module-lexer';
import { load } from 'js-yaml';
import { scratch } from './fixtures.js';
import manifest from '../package.json' with { type: 'json' };
import lock from '../package-lock.json' with { type: 'json' };
import profile from '../profile/package.json' with { type: 'json' };
import * as plugin from '../index.js';
import * as replica from '../replica.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const read = (file, directory = root) => readFileSync(join(directory, file), 'utf8');
const npm = (...args) => JSON.parse(execFileSync('npm', args, { cwd: root, encoding: 'utf8' }));

function localFile(directory, from, specifier, files) {
  const path = fileURLToPath(new URL(specifier, pathToFileURL(join(directory, from))));
  const rel = relative(directory, path);
  assert.ok(rel && rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel), `${from} escapes the package`);
  assert.ok(files.has(rel), `${from} references unpacked file ${rel}`);
  assert.equal(realpathSync(path), path, `${rel} must be a regular in-package path`);
  return rel;
}

async function verifyImports(directory, entries, files) {
  await init;
  const visited = new Set();
  const visit = file => {
    if (visited.has(file)) return;
    visited.add(file);
    if (!/\.[cm]?js$/.test(file)) return;
    const body = read(file, directory);
    for (const { n: specifier, d } of parse(body, file)[0]) {
      if (d === -2) continue; // import.meta
      assert.ok(specifier, `${file} must use a literal import specifier`);
      if (specifier.startsWith('.')) {
        visit(localFile(directory, file, specifier, files));
      } else {
        assert.ok(isBuiltin(specifier) || Object.hasOwn(manifest.dependencies, specifier), `${file} has undeclared import ${specifier}`);
      }
    }
    for (const match of body.matchAll(/new URL\(\s*['"]([^'"]+)['"]\s*,\s*import\.meta\.url\s*\)/g)) {
      visit(localFile(directory, file, match[1], files));
    }
  };
  for (const entry of entries) visit(entry);
  return visited;
}

function verifyPublic(file, body) {
  assert.doesNotMatch(body, /(?:^|[^A-Za-z0-9_])(?:\/home\/|\/Users\/)/, `${file} contains a local home path`);
  assert.doesNotMatch(body, /\.\.\/\.\.\/\.\./, `${file} contains a parent path escape`);
  assert.doesNotMatch(body, /\bapps\/[a-z0-9-]+-dsh\b/i, `${file} contains a cross-repository workspace path`);
  // These are public documentation/dependency hosts, reserved examples, or the loopback listener.
  for (const [, host] of body.matchAll(/\b(?:https?|nats):\/\/([a-z\d.-]+)/gi)) {
    assert.ok(['github.com', 'registry.npmjs.org', 'www.apache.org', '127.0.0.1'].includes(host)
      || host.endsWith('.example.test'), `${file} contains an unexpected host`);
  }
}

test('the two YAML patches mount their published Cordis entries', () => {
  assert.equal(manifest.dsh.bundle.patch, './cordis.patch.yml');
  assert.equal(manifest.exports['.'], './index.js');
  assert.equal(manifest.exports['./replica'], './replica.js');
  assert.deepEqual(load(read(manifest.dsh.bundle.patch)), [{ insert: [{ id: 'arca-dsh', name: manifest.name }] }]);
  assert.deepEqual(load(read('cloud-doctor.patch.yml')), [{ insert: [{ id: 'cloud-doctor-replica', name: 'arca-dsh/replica' }] }]);
  assert.deepEqual(profile.dsh.profile.bundles, ['@deepseek-ai/dsh-base']);
  assert.equal(plugin.name, 'arca-dsh');
  assert.equal(replica.name, 'cloud-doctor-replica');
  assert.deepEqual(replica.inject, ['llm']);
});

test('the main plugin activates only the configured modes', () => {
  const mounted = [];
  const ctx = { plugin: (...args) => mounted.push(args) };
  assert.deepEqual(plugin.Config({}), { cloudDoctor: false });
  plugin.apply(ctx, plugin.Config({}));
  assert.equal(mounted.length, 0);
  const local = { socketPath: '/run/arca/arca.sock', viewerTokenPath: '/path/to/token' };
  assert.throws(() => plugin.Config({ local: { socketPath: local.socketPath } }));
  assert.throws(() => plugin.Config({ local: { ...local, socketPath: 'relative.sock' } }));
  plugin.apply(ctx, plugin.Config({ local }));
  assert.deepEqual(mounted[0][0].inject, ['agents', 'tools']);
  assert.deepEqual(mounted[0][1], local);
  assert.equal(mounted.length, 1);
  mounted.length = 0;
  plugin.apply(ctx, plugin.Config({ cloudDoctor: true }));
  assert.deepEqual(mounted, [[replica]]);
  mounted.length = 0;
  plugin.apply(ctx, plugin.Config({ local, cloudDoctor: true }));
  assert.equal(mounted.length, 2);
  assert.equal(mounted[1][0], replica);
});

test('the npm artifact is self-contained and every runtime file is declared', async t => {
  const dir = await scratch(t);
  const [preview] = npm('pack', '--dry-run', '--json');
  const files = new Set(preview.files.map(({ path }) => path));
  assert.deepEqual([...files].sort(), [...manifest.files, 'package.json'].sort());
  const [packed] = npm('pack', '--json', '--pack-destination', dir);
  assert.deepEqual(packed.files, preview.files);
  const modules = join(dir, 'node_modules');
  const installed = join(modules, 'arca-dsh');
  mkdirSync(installed, { recursive: true });
  execFileSync('tar', ['-xzf', join(dir, packed.filename), '--strip-components=1', '-C', installed]);
  for (const file of [...files, 'package-lock.json']) {
    const body = read(file, file === 'package-lock.json' ? root : installed);
    verifyPublic(file, body);
  }
  const entries = Object.values(manifest.exports).map(entry => entry.slice(2).replace('*', 'pt-br'));
  for (const entry of entries) assert.ok(files.has(entry), `missing export ${entry}`);
  const visited = await verifyImports(installed, entries, files);
  assert.deepEqual([...visited].sort(), [...files].filter(file => /\.[cm]?js$/.test(file)
    || ['locale/pt-br.json', 'profile/chief-prompt.md', 'profile/prompt.md', 'package.json'].includes(file)).sort());
  for (const [source, prompt] of [['doctor-replica', 'prompt'], ['doctor-chief', 'chief-prompt']]) {
    const path = `profile/${prompt}.md`;
    const withoutPrompt = new Set(files);
    withoutPrompt.delete(path);
    await assert.rejects(verifyImports(installed, entries, withoutPrompt), {
      message: `src/${source}.js references unpacked file ${path}`,
    });
  }
  assert.throws(() => localFile(installed, 'index.js', '../outside.js', files), /escapes the package/);
  assert.throws(() => verifyPublic('example', '/home/sample/file'), /local home path/);
  assert.throws(() => verifyPublic('example', '/Users/sample/file'), /local home path/);
  assert.throws(() => verifyPublic('example', '../../../outside.js'), /parent path escape/);
  assert.throws(() => verifyPublic('example', 'apps/sample-dsh'), /cross-repository workspace path/);
  assert.throws(() => verifyPublic('example', 'https://192.0.2.1/'), /unexpected host/);

  // Use only production dependencies installed by npm ci from the committed lockfile.
  for (const [path, info] of Object.entries(lock.packages)) {
    if (!path || info.dev) continue;
    cpSync(resolve(root, path), resolve(dir, path), { recursive: true });
  }
  execFileSync(process.execPath, ['--input-type=module', '--eval', `
    import assert from 'node:assert/strict';
    import { name } from 'arca-dsh';
    import { createCloudDoctor } from 'arca-dsh/cloud-doctor';
    import { apply, startDoctorReplica } from 'arca-dsh/replica';
    import { PROTOCOL_VERSION } from 'arca-dsh/arca-client';
    import { PROPOSE_TOOL } from 'arca-dsh/arca-tools';
    import copy from 'arca-dsh/locale/pt-br.json' with { type: 'json' };
    import manifest from 'arca-dsh/package.json' with { type: 'json' };
    assert.equal(name, manifest.name);
    for (const fn of [createCloudDoctor, apply, startDoctorReplica]) assert.equal(typeof fn, 'function');
    assert.equal(PROTOCOL_VERSION, '2025-11-25');
    assert.equal(PROPOSE_TOOL, 'arca_propose');
    assert.equal(copy.openLabel, 'Abrir Automagik');
  `], { cwd: dir, encoding: 'utf8' });
});
