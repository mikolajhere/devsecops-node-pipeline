import { afterEach, describe, expect, it } from 'vitest';
import type { AddressInfo } from 'node:net';
import type http from 'node:http';
import { createApp } from '../src/app.js';

const TEST_API_KEY = 'test-only-api-key-not-used-in-prod-123456';

let activeServer: http.Server | null = null;

async function startTestServer(options?: {
  maxBodyBytes?: number;
  rateLimitMax?: number;
  logger?: (entry: Record<string, unknown>) => void;
}): Promise<string> {
  const server = createApp({
    apiKey: TEST_API_KEY,
    ...(options?.maxBodyBytes !== undefined ? { maxBodyBytes: options.maxBodyBytes } : {}),
    rateLimitMax: options?.rateLimitMax ?? 50,
    logger: options?.logger ?? (() => {}),
  });
  activeServer = server;
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return `http://127.0.0.1:${port}`;
}

afterEach(async () => {
  if (activeServer) {
    await new Promise<void>((resolve) => activeServer?.close(() => resolve()));
    activeServer = null;
  }
});

describe('Security controls', () => {
  it('sets defensive HTTP security headers on responses', async () => {
    const baseUrl = await startTestServer();
    const res = await fetch(`${baseUrl}/health`);

    expect(res.status).toBe(200);
    expect(res.headers.get('content-security-policy')).toContain("default-src 'none'");
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('referrer-policy')).toBe('no-referrer');
    expect(res.headers.get('strict-transport-security')).toContain('max-age=');
  });

  it('rejects missing or wrong API key and redacts key in audit logs', async () => {
    const logs: Record<string, unknown>[] = [];
    const baseUrl = await startTestServer({ logger: (entry) => logs.push(entry) });

    const res = await fetch(`${baseUrl}/api/notes`, {
      headers: { 'x-api-key': 'wrong-secret-value' },
    });

    expect(res.status).toBe(401);
    expect(logs).toHaveLength(1);
    const serialized = JSON.stringify(logs[0]);
    expect(serialized).not.toContain('wrong-secret-value');
    expect(serialized).toContain('[REDACTED]');
  });

  it('creates and lists notes with valid API key and payload', async () => {
    const baseUrl = await startTestServer();

    const createRes = await fetch(`${baseUrl}/api/notes`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-api-key': TEST_API_KEY,
      },
      body: JSON.stringify({
        title: 'SSH brute force observed',
        body: 'Blocked source IP after 15 failed logins.',
        severity: 'high',
      }),
    });

    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as { id: string; severity: string };
    expect(created.id).toBeTruthy();
    expect(created.severity).toBe('high');

    const listRes = await fetch(`${baseUrl}/api/notes`, {
      headers: { 'x-api-key': TEST_API_KEY },
    });
    expect(listRes.status).toBe(200);
    const listed = (await listRes.json()) as { items: unknown[] };
    expect(listed.items).toHaveLength(1);
  });

  it('rejects prototype pollution keys and invalid severity', async () => {
    const baseUrl = await startTestServer();

    const protoRes = await fetch(`${baseUrl}/api/notes`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-api-key': TEST_API_KEY,
      },
      body: '{"__proto__":{"admin":true},"title":"Test note","body":"hello","severity":"low"}',
    });
    expect(protoRes.status).toBe(400);

    const badSev = await fetch(`${baseUrl}/api/notes`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-api-key': TEST_API_KEY,
      },
      body: JSON.stringify({ title: 'Valid title', body: 'Valid body', severity: 'critical' }),
    });
    expect(badSev.status).toBe(400);
  });

  it('enforces request size limit (413) and rate limit (429)', async () => {
    const baseUrl = await startTestServer({ maxBodyBytes: 64, rateLimitMax: 2 });

    const oversized = await fetch(`${baseUrl}/api/notes`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-api-key': TEST_API_KEY,
      },
      body: JSON.stringify({ title: 'Too large', body: 'x'.repeat(200), severity: 'low' }),
    });
    expect(oversized.status).toBe(413);

    const second = await fetch(`${baseUrl}/api/notes`, {
      headers: { 'x-api-key': TEST_API_KEY },
    });
    expect(second.status).toBe(200);

    const third = await fetch(`${baseUrl}/api/notes`, {
      headers: { 'x-api-key': TEST_API_KEY },
    });
    expect(third.status).toBe(429);
    expect(third.headers.get('retry-after')).toBeTruthy();
  });
});
