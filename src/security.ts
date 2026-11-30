import crypto from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';

export interface RateLimitConfig {
  maxRequests: number;
  windowMs: number;
  maxEntries?: number;
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
}

export function applySecurityHeaders(res: ServerResponse): void {
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), camera=(), microphone=()');
  res.setHeader('Cache-Control', 'no-store');
}

export function verifyApiKey(provided: string | undefined, expected: string): boolean {
  if (!provided || !expected) {
    return false;
  }
  const providedHash = crypto.createHash('sha256').update(provided).digest();
  const expectedHash = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(providedHash, expectedHash);
}

export function parsePositiveInt(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  if (!/^\d+$/.test(raw.trim())) {
    throw new Error(`Invalid ${name}: expected positive integer, got "${raw}"`);
  }
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new Error(`Invalid ${name}: must be greater than 0`);
  }
  return parsed;
}

export class MemoryRateLimiter {
  private readonly hits = new Map<string, { count: number; resetAt: number }>();
  private readonly maxEntries: number;

  constructor(private readonly config: RateLimitConfig) {
    if (!Number.isFinite(config.maxRequests) || config.maxRequests <= 0) {
      throw new Error('RateLimitConfig.maxRequests must be a positive number');
    }
    if (!Number.isFinite(config.windowMs) || config.windowMs <= 0) {
      throw new Error('RateLimitConfig.windowMs must be a positive number');
    }
    this.maxEntries = config.maxEntries ?? 10_000;
  }

  size(): number {
    return this.hits.size;
  }

  check(clientId: string, now = Date.now()): RateLimitResult {
    const entry = this.hits.get(clientId);

    if (!entry || now >= entry.resetAt) {
      if (this.hits.size >= this.maxEntries && !this.hits.has(clientId)) {
        this.prune(now);
        if (this.hits.size >= this.maxEntries) {
          const oldestKey = this.hits.keys().next().value;
          if (oldestKey !== undefined) {
            this.hits.delete(oldestKey);
          }
        }
      }
      this.hits.set(clientId, { count: 1, resetAt: now + this.config.windowMs });
      return {
        allowed: true,
        remaining: Math.max(0, this.config.maxRequests - 1),
        retryAfterSec: 0,
      };
    }

    if (entry.count >= this.config.maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      return { allowed: false, remaining: 0, retryAfterSec };
    }

    entry.count += 1;
    return {
      allowed: true,
      remaining: Math.max(0, this.config.maxRequests - entry.count),
      retryAfterSec: 0,
    };
  }

  prune(now = Date.now()): void {
    for (const [key, value] of this.hits.entries()) {
      if (now >= value.resetAt) {
        this.hits.delete(key);
      }
    }
  }
}

export function getClientIp(req: IncomingMessage): string {
  return req.socket.remoteAddress ?? 'unknown';
}

const SENSITIVE_HEADER_RE = /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token|x-csrf-token)$/i;

export function redactHeaders(
  headers: IncomingMessage['headers']
): Record<string, string | string[] | undefined> {
  const safe: Record<string, string | string[] | undefined> = {};
  for (const [key, value] of Object.entries(headers)) {
    safe[key] = SENSITIVE_HEADER_RE.test(key) ? '[REDACTED]' : value;
  }
  return safe;
}

export interface ValidatedNoteInput {
  title: string;
  body: string;
  severity: 'low' | 'medium' | 'high';
}

const ALLOWED_SEVERITIES = new Set(['low', 'medium', 'high']);

export function validateNotePayload(
  raw: unknown
): { ok: true; data: ValidatedNoteInput } | { ok: false; error: string } {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, error: 'Payload must be a JSON object' };
  }

  const record = raw as Record<string, unknown>;
  for (const forbidden of ['__proto__', 'constructor', 'prototype']) {
    if (Object.prototype.hasOwnProperty.call(record, forbidden)) {
      return { ok: false, error: 'Forbidden property name in payload' };
    }
  }

  const title = typeof record['title'] === 'string' ? record['title'].trim() : '';
  const body = typeof record['body'] === 'string' ? record['body'].trim() : '';
  const severity = typeof record['severity'] === 'string' ? record['severity'].trim() : 'low';

  if (title.length < 3 || title.length > 120) {
    return { ok: false, error: 'Title must be between 3 and 120 characters' };
  }
  if (body.length < 1 || body.length > 2000) {
    return { ok: false, error: 'Body must be between 1 and 2000 characters' };
  }
  if (!ALLOWED_SEVERITIES.has(severity)) {
    return { ok: false, error: 'Severity must be one of: low, medium, high' };
  }

  return {
    ok: true,
    data: {
      title,
      body,
      severity: severity as ValidatedNoteInput['severity'],
    },
  };
}
