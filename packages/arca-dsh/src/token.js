import { constants } from 'node:fs';
import { open } from 'node:fs/promises';

const MAX_TOKEN_BYTES = 4096;
const INVALID_TOKEN = 'Token requires a regular 0400 file with a valid bearer.';

export async function readToken(path) {
  let file;
  try {
    // Inspect the opened inode: refuse symlinks, devices, FIFOs and permission races.
    file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const stat = await file.stat();
    if (!stat.isFile() || (stat.mode & 0o7777) !== 0o400 || stat.size > MAX_TOKEN_BYTES) throw new Error(INVALID_TOKEN);
    // Bound the read even if the opened file grows after stat().
    const bytes = Buffer.alloc(MAX_TOKEN_BYTES + 1);
    let size = 0;
    while (size < bytes.length) {
      const { bytesRead } = await file.read(bytes, size, bytes.length - size);
      if (bytesRead === 0) break;
      size += bytesRead;
    }
    const token = bytes.toString('utf8', 0, size).trim();
    if (size > MAX_TOKEN_BYTES || !/^[A-Za-z0-9_-]+$/.test(token)) throw new Error(INVALID_TOKEN);
    return token;
  } catch {
    throw new Error(INVALID_TOKEN);
  } finally {
    await file?.close().catch(() => {});
  }
}
