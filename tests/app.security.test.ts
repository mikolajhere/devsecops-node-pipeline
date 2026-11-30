import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { MemoryRateLimiter, parsePositiveInt } from '../src/security.js';

const TEST_API_KEY = 'test-only-api-key-not-used-in-prod-123456';

let activeServer: http.Server | null = null;

async function startTestServer(options?: {
  maxBodyBytes?: number;
  maxNotes?: number;
  rateLimitMax?: number;
  logger?: (entry: Record<string, unknown>) => void;
}): Promise<{ baseUrl: string; port: number }> {
  const server = createApp({
    apiKey: TEST_API_KEY,
    ...(options?.maxBodyBytes !== undefined ? { maxBodyBytes: options.maxBodyBytes } : {}),
    ...(options?.maxNotes !== undefined ? { maxNotes: options.maxNotes } : {}),
    rateLimitMax: options?.rateLimitMax ?? 50,
    logger: options?.logger ?? (() => {}),
  });
  activeServer = server;
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { baseUrl: `http://127.0.0.1:${port}`, port };
}

afterEach(async () => {
  if (activeServer) {
    await new Promise<void>((resolve) => activeServer?.close(() => resolve()));
    activeServer = null;
  }
});

describe('Security controls', () => {
  it('sets defensive HTTP security headers on responses', async () => {
    const { baseUrl } = await startTestServer();
    const res = await fetch(`${baseUrl}/health`);

    expect(res.status).toBe(200);
    expect(res.headers.get('content-security-policy')).toContain("default-src 'none'");
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('referrer-policy')).toBe('no-referrer');
    expect(res.headers.get('strict-transport-security')).toContain('max-age=');
  });

  it('rejects malformed or protocol-relative URLs (GET //) with 400 without crashing', async () => {
    const { port } = await startTestServer();

    const statusCode = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        { hostname: '127.0.0.1', port, method: 'GET', path: '//' },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        }
      );
      req.on('error', reject);
      req.end();
    });

    expect(statusCode).toBe(400);

    // Server stays alive after malformed request
    const health = await fetch(`http://127.0.0.1:${port}/health`);
    expect(health.status).toBe(200);
  });

  it('rejects missing or wrong API key and redacts sensitive headers in audit logs', async () => {
    const logs: Record<string, unknown>[] = [];
    const { baseUrl } = await startTestServer({ logger: (entry) => logs.push(entry) });

    const res = await fetch(`${baseUrl}/api/notes`, {
      headers: {
        'x-api-key': 'wrong-secret-value',
        'x-auth-token': 'another-secret-token',
      },
    });

    expect(res.status).toBe(401);
    expect(logs).toHaveLength(1);
    const serialized = JSON.stringify(logs[0]);
    expect(serialized).not.toContain('wrong-secret-value');
    expect(serialized).not.toContain('another-secret-token');
    expect(serialized).toContain('[REDACTED]');
  });

  it('creates and lists notes with pagination, enforcing store capacity limit', async () => {
    const { baseUrl } = await startTestServer({ maxNotes: 2 });

    for (const idx of [1, 2]) {
      const createRes = await fetch(`${baseUrl}/api/notes`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'x-api-key': TEST_API_KEY,
        },
        body: JSON.stringify({
          title: `Incident note ${idx}`,
          body: 'Blocked source IP after repeated failed logins.',
          severity: 'high',
        }),
      });
      expect(createRes.status).toBe(201);
    }

    const overflowRes = await fetch(`${baseUrl}/api/notes`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': TEST_API_KEY },
      body: JSON.stringify({ title: 'Third note', body: 'Should hit cap', severity: 'low' }),
    });
    expect(overflowRes.status).toBe(507);

    const listRes = await fetch(`${baseUrl}/api/notes?limit=1&offset=1`, {
      headers: { 'x-api-key': TEST_API_KEY },
    });
    expect(listRes.status).toBe(200);
    const listed = (await listRes.json()) as { items: unknown[]; total: number };
    expect(listed.items).toHaveLength(1);
    expect(listed.total).toBe(2);
  });

  it('rejects malformed JSON, wrong content-type, 404, 405 with Allow header, and invalid payload', async () => {
    const { baseUrl } = await startTestServer();

    const badCt = await fetch(`${baseUrl}/api/notes`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain', 'x-api-key': TEST_API_KEY },
      body: 'hello',
    });
    expect(badCt.status).toBe(415);

    const badJson = await fetch(`${baseUrl}/api/notes`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': TEST_API_KEY },
      body: '{invalid-json',
    });
    expect(badJson.status).toBe(400);

    const protoRes = await fetch(`${baseUrl}/api/notes`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': TEST_API_KEY },
      body: '{"__proto__":{"admin":true},"title":"Test note","body":"hello","severity":"low"}',
    });
    expect(protoRes.status).toBe(400);

    const methodNotAllowed = await fetch(`${baseUrl}/api/notes`, {
      method: 'DELETE',
      headers: { 'x-api-key': TEST_API_KEY },
    });
    expect(methodNotAllowed.status).toBe(405);
    expect(methodNotAllowed.headers.get('allow')).toBe('GET, POST');

    const notFound = await fetch(`${baseUrl}/unknown`);
    expect(notFound.status).toBe(404);
  });

  it('enforces body size limit (413) for both Content-Length and chunked streams, plus rate limit (429)', async () => {
    const { baseUrl, port } = await startTestServer({ maxBodyBytes: 64, rateLimitMax: 3 });

    const oversized = await fetch(`${baseUrl}/api/notes`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': TEST_API_KEY },
      body: JSON.stringify({ title: 'Too large', body: 'x'.repeat(200), severity: 'low' }),
    });
    expect(oversized.status).toBe(413);

    // Chunked transfer encoding (no Content-Length header)
    const chunkedStatus = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port,
          method: 'POST',
          path: '/api/notes',
          headers: {
            'content-type': 'application/json',
            'x-api-key': TEST_API_KEY,
            'transfer-encoding': 'chunked',
          },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        }
      );
      req.on('error', () => {
        // Server closes connection after flushing 413
      });
      req.write('{"title":"Chunked","body":"');
      req.write('a'.repeat(120));
      req.end('","severity":"low"}');
      setTimeout(() => reject(new Error('Chunked request timed out')), 3000).unref();
    });
    expect(chunkedStatus).toBe(413);

    const third = await fetch(`${baseUrl}/api/notes`, {
      headers: { 'x-api-key': TEST_API_KEY },
    });
    expect(third.status).toBe(200);

    const fourth = await fetch(`${baseUrl}/api/notes`, {
      headers: { 'x-api-key': TEST_API_KEY },
    });
    expect(fourth.status).toBe(429);
    expect(fourth.headers.get('retry-after')).toBeTruthy();
  });

  it('bounds rate limiter memory and resets expired windows', () => {
    const limiter = new MemoryRateLimiter({ maxRequests: 1, windowMs: 1000, maxEntries: 2 });
    expect(limiter.check('10.0.0.1', 0).allowed).toBe(true);
    expect(limiter.check('10.0.0.1', 100).allowed).toBe(false);
    expect(limiter.check('10.0.0.1', 1001).allowed).toBe(true);

    limiter.check('10.0.0.2', 1002);
    limiter.check('10.0.0.3', 1003);
    expect(limiter.size()).toBeLessThanOrEqual(2);

    expect(() => parsePositiveInt('abc', 60, 'RATE_LIMIT_MAX')).toThrow();
    expect(() => parsePositiveInt('0', 60, 'RATE_LIMIT_MAX')).toThrow();
    expect(parsePositiveInt('45', 60, 'RATE_LIMIT_MAX')).toBe(45);
  });
});
