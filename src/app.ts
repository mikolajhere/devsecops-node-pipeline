import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import {
  MemoryRateLimiter,
  applySecurityHeaders,
  getClientIp,
  redactHeaders,
  validateNotePayload,
  verifyApiKey,
} from './security.js';
import { NoteStore } from './store.js';

export interface AppConfig {
  apiKey: string;
  maxBodyBytes?: number;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
  logger?: (entry: Record<string, unknown>) => void;
}

class PayloadTooLargeError extends Error {}
class InvalidJsonError extends Error {}

function readJsonBody(req: IncomingMessage, maxBytes: number): Promise<unknown> {
  const declaredLength = Number.parseInt(req.headers['content-length'] ?? '', 10);
  if (!Number.isNaN(declaredLength) && declaredLength > maxBytes) {
    req.resume();
    return Promise.reject(new PayloadTooLargeError('Request body too large'));
  }

  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    req.on('data', (chunk: Buffer) => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        settled = true;
        req.resume();
        reject(new PayloadTooLargeError('Request body too large'));
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      const rawText = Buffer.concat(chunks).toString('utf8');
      if (!rawText) {
        reject(new InvalidJsonError('Empty JSON body'));
        return;
      }
      try {
        resolve(JSON.parse(rawText));
      } catch {
        reject(new InvalidJsonError('Malformed JSON body'));
      }
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function sendJson(res: ServerResponse, statusCode: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Length', Buffer.byteLength(body));
  res.end(body);
}

export function createApp(config: AppConfig): http.Server {
  const maxBodyBytes = config.maxBodyBytes ?? 16 * 1024;
  const store = new NoteStore();
  const limiter = new MemoryRateLimiter({
    maxRequests: config.rateLimitMax ?? 60,
    windowMs: config.rateLimitWindowMs ?? 60_000,
  });
  const log =
    config.logger ??
    ((entry: Record<string, unknown>) => {
      process.stdout.write(`${JSON.stringify(entry)}\n`);
    });

  return http.createServer(async (req, res) => {
    applySecurityHeaders(res);

    const method = req.method ?? 'GET';
    const url = new URL(req.url ?? '/', 'http://localhost');
    const clientIp = getClientIp(req);

    if (method === 'GET' && url.pathname === '/health') {
      sendJson(res, 200, { status: 'ok' });
      return;
    }

    const rate = limiter.check(clientIp);
    res.setHeader('X-RateLimit-Remaining', String(rate.remaining));
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSec));
      log({
        event: 'rate_limit_exceeded',
        method,
        path: url.pathname,
        ip: clientIp,
      });
      sendJson(res, 429, { error: 'Too many requests' });
      return;
    }

    if (url.pathname === '/api/notes') {
      const apiKeyHeader = req.headers['x-api-key'];
      const providedKey = Array.isArray(apiKeyHeader) ? apiKeyHeader[0] : apiKeyHeader;

      if (!verifyApiKey(providedKey, config.apiKey)) {
        log({
          event: 'auth_failed',
          method,
          path: url.pathname,
          ip: clientIp,
          headers: redactHeaders(req.headers),
        });
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }

      if (method === 'GET') {
        sendJson(res, 200, { items: store.list() });
        return;
      }

      if (method === 'POST') {
        const contentType = req.headers['content-type'] ?? '';
        if (!contentType.toLowerCase().includes('application/json')) {
          sendJson(res, 415, { error: 'Content-Type must be application/json' });
          return;
        }

        try {
          const parsed = await readJsonBody(req, maxBodyBytes);
          const validation = validateNotePayload(parsed);
          if (!validation.ok) {
            sendJson(res, 400, { error: validation.error });
            return;
          }
          const created = store.add(validation.data);
          log({
            event: 'note_created',
            id: created.id,
            severity: created.severity,
            ip: clientIp,
          });
          sendJson(res, 201, created);
        } catch (err) {
          if (err instanceof PayloadTooLargeError) {
            sendJson(res, 413, { error: 'Request body too large' });
            return;
          }
          if (err instanceof InvalidJsonError) {
            sendJson(res, 400, { error: err.message });
            return;
          }
          sendJson(res, 500, { error: 'Internal server error' });
        }
        return;
      }

      sendJson(res, 405, { error: 'Method not allowed' });
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  });
}
