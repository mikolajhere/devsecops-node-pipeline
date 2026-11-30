import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import {
  MemoryRateLimiter,
  applySecurityHeaders,
  getClientIp,
  redactHeaders,
  validateNotePayload,
  verifyApiKey,
} from './security.js';
import { NoteStore, StoreLimitError } from './store.js';

export interface AppConfig {
  apiKey: string;
  maxBodyBytes?: number;
  maxNotes?: number;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
  rateLimitMaxEntries?: number;
  logger?: (entry: Record<string, unknown>) => void;
}

class PayloadTooLargeError extends Error {}
class InvalidJsonError extends Error {}

function readJsonBody(req: IncomingMessage, maxBytes: number): Promise<unknown> {
  const declaredLength = Number.parseInt(req.headers['content-length'] ?? '', 10);
  if (!Number.isNaN(declaredLength) && declaredLength > maxBytes) {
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
        req.pause();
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

function sendJson(res: ServerResponse, statusCode: number, payload: unknown, close = false): void {
  if (res.writableEnded) return;
  const body = JSON.stringify(payload);
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Length', Buffer.byteLength(body));
  if (close) {
    res.setHeader('Connection', 'close');
  }
  res.end(body);
}

function parseSafeRequestUrl(rawUrl: string | undefined): URL | null {
  const candidate = rawUrl ?? '/';
  if (!candidate.startsWith('/') || candidate.startsWith('//')) {
    return null;
  }
  try {
    return new URL(candidate, 'http://localhost');
  } catch {
    return null;
  }
}

function isJsonContentType(header: string | undefined): boolean {
  if (!header) return false;
  const mediaType = header.split(';', 1)[0]?.trim().toLowerCase();
  return mediaType === 'application/json';
}

export function createApp(config: AppConfig): http.Server {
  const maxBodyBytes = config.maxBodyBytes ?? 16 * 1024;
  const store = new NoteStore(config.maxNotes ?? 1000);
  const limiter = new MemoryRateLimiter({
    maxRequests: config.rateLimitMax ?? 60,
    windowMs: config.rateLimitWindowMs ?? 60_000,
    ...(config.rateLimitMaxEntries !== undefined
      ? { maxEntries: config.rateLimitMaxEntries }
      : {}),
  });
  const log =
    config.logger ??
    ((entry: Record<string, unknown>) => {
      process.stdout.write(`${JSON.stringify(entry)}\n`);
    });

  return http.createServer((req, res) => {
    void handleRequest(req, res).catch(() => {
      sendJson(res, 500, { error: 'Internal server error' }, true);
    });
  });

  async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    applySecurityHeaders(res);

    const method = req.method ?? 'GET';
    const url = parseSafeRequestUrl(req.url);
    if (!url) {
      sendJson(res, 400, { error: 'Invalid request URL' });
      return;
    }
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
        const limitParam = Number.parseInt(url.searchParams.get('limit') ?? '50', 10);
        const offsetParam = Number.parseInt(url.searchParams.get('offset') ?? '0', 10);
        const page = store.list(
          Number.isNaN(limitParam) ? 50 : limitParam,
          Number.isNaN(offsetParam) ? 0 : offsetParam
        );
        sendJson(res, 200, page);
        return;
      }

      if (method === 'POST') {
        if (!isJsonContentType(req.headers['content-type'])) {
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
            sendJson(res, 413, { error: 'Request body too large' }, true);
            res.once('finish', () => req.destroy());
            return;
          }
          if (err instanceof InvalidJsonError) {
            sendJson(res, 400, { error: err.message });
            return;
          }
          if (err instanceof StoreLimitError) {
            sendJson(res, 507, { error: err.message });
            return;
          }
          sendJson(res, 500, { error: 'Internal server error' });
        }
        return;
      }

      res.setHeader('Allow', 'GET, POST');
      sendJson(res, 405, { error: 'Method not allowed' });
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  }
}
