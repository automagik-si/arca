import { request } from 'node:http';
import { readToken } from './token.js';
import manifest from '../package.json' with { type: 'json' };

export const PROTOCOL_VERSION = '2025-11-25';
const MAX_BODY = 4 * 1024 * 1024;
const messages = {
  token: 'Arca token requires a regular 0400 file with a valid bearer.',
  unavailable: 'Arca socket is unavailable or timed out.',
  unauthorized: 'Arca refused the bearer token (401).',
  forbidden: 'Arca refused the request (403).',
  http: 'Arca returned an unsuccessful HTTP status.',
  json: 'Arca returned malformed JSON or an invalid MCP response.',
  rpc: 'Arca could not complete the MCP request.',
  protocol: 'Arca returned an unsupported MCP protocol version.',
};

export class ArcaError extends Error {
  constructor(code) {
    super(messages[code] ?? 'Arca request failed.');
    this.code = code;
  }
}

function redact(value, bearer) {
  if (typeof value === 'string') return value.replace(bearer, '[redacted]');
  if (Array.isArray(value)) return value.map(item => redact(item, bearer));
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [redact(key, bearer), redact(item, bearer)]));
}

async function rpc(config, id, method, params, signal) {
  // Authentication is refreshed for every HTTP call, including initialize.
  const token = await readToken(config.viewerTokenPath).catch(() => { throw new ArcaError('token'); });
  const body = JSON.stringify({ jsonrpc: '2.0', id, method, params });
  return new Promise((resolve, reject) => {
    const fail = (code) => reject(new ArcaError(code));
    const timeout = AbortSignal.timeout(config.timeoutMs ?? 5000);
    const req = request({
      socketPath: config.socketPath,
      path: '/mcp',
      method: 'POST',
      signal: signal ? AbortSignal.any([timeout, signal]) : timeout,
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        Authorization: `Bearer ${token}`,
        'MCP-Protocol-Version': PROTOCOL_VERSION,
        'Content-Length': Buffer.byteLength(body),
      },
    }, (res) => {
      if (res.statusCode !== 200) {
        fail(res.statusCode === 401 ? 'unauthorized' : res.statusCode === 403 ? 'forbidden' : 'http');
        res.destroy();
        return;
      }
      const chunks = [];
      let size = 0;
      res.on('data', (chunk) => {
        size += chunk.length;
        if (size > MAX_BODY) {
          fail('json');
          res.destroy();
        } else chunks.push(chunk);
      });
      res.on('error', () => fail('unavailable'));
      res.on('end', () => {
        try {
          const value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (value?.jsonrpc !== '2.0' || value.id !== id) throw new ArcaError('json');
          if (value.error || value.result?.isError) throw new ArcaError('rpc');
          if (!value.result || typeof value.result !== 'object') throw new ArcaError('json');
          resolve({ result: value.result, token });
        } catch (error) {
          fail(error instanceof ArcaError ? error.code : 'json');
        }
      });
    });
    req.on('error', () => fail('unavailable'));
    req.end(body);
  });
}

export function createArcaClient(config) {
  let nextId = 0;
  return {
    async call(name, args = {}, signal) {
      const { result: initialized, token: initializeToken } = await rpc(config, ++nextId, 'initialize', {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: 'arca-dsh', version: manifest.version },
      }, signal);
      if (initialized.protocolVersion !== PROTOCOL_VERSION) throw new ArcaError('protocol');
      const { result, token } = await rpc(config, ++nextId, 'tools/call', { name, arguments: args }, signal);
      try {
        const value = result.structuredContent ?? JSON.parse(result.content?.find((item) => item.type === 'text')?.text);
        if (!value || typeof value !== 'object') throw new ArcaError('json');
        // Decode text blocks first so JSON escapes cannot disguise an echoed bearer.
        // Both requests can have used different credentials during rotation.
        const tokens = [token, initializeToken].sort((a, b) => b.length - a.length);
        return redact(value, new RegExp(tokens.join('|'), 'g'));
      } catch {
        throw new ArcaError('json');
      }
    },
  };
}
