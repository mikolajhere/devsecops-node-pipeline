import { createApp } from './app.js';

const port = Number.parseInt(process.env['PORT'] ?? '3000', 10);
const apiKey = process.env['API_KEY'] ?? '';
const rateLimitMax = Number.parseInt(process.env['RATE_LIMIT_MAX'] ?? '60', 10);
const rateLimitWindowMs = Number.parseInt(process.env['RATE_LIMIT_WINDOW_MS'] ?? '60000', 10);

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
