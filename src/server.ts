import { createApp } from './app.js';
import { parsePositiveInt } from './security.js';

let port: number;
let rateLimitMax: number;
let rateLimitWindowMs: number;

try {
  port = parsePositiveInt(process.env['PORT'], 3000, 'PORT');
  if (port > 65535) {
    throw new Error('Invalid PORT: must be <= 65535');
  }
  rateLimitMax = parsePositiveInt(process.env['RATE_LIMIT_MAX'], 60, 'RATE_LIMIT_MAX');
  rateLimitWindowMs = parsePositiveInt(
    process.env['RATE_LIMIT_WINDOW_MS'],
    60_000,
    'RATE_LIMIT_WINDOW_MS'
  );
} catch (err) {
  process.stderr.write(`Startup error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
}

const apiKey = process.env['API_KEY'] ?? '';
if (!apiKey || apiKey.length < 16) {
  process.stderr.write('Startup error: API_KEY env var must be set (min 16 chars).\n');
  process.exit(1);
}

const server = createApp({ apiKey, rateLimitMax, rateLimitWindowMs });

server.listen(port, '0.0.0.0', () => {
  process.stdout.write(JSON.stringify({ event: 'server_started', port }) + '\n');
});

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
  });
}
