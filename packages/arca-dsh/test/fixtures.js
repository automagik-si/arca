import { mkdtemp, rm } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

export async function scratch(t) {
  const dir = await mkdtemp(fileURLToPath(new URL('.test-', import.meta.url)));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}
