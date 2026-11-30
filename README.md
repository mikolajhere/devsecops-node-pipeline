# devsecops-node-pipeline

A small Node.js/TypeScript HTTP API paired with automated local and CI security checks (GitHub Actions and GitLab CI): unit/integration security tests, secret scanning (Gitleaks), static analysis (Semgrep), and container/dependency scanning (Trivy).

## What is inside

- `src/`: zero-dependency TypeScript HTTP API with JSON schema validation, rejection of `__proto__`/`constructor`/`prototype` keys, constant-time API key checks (`crypto.timingSafeEqual`), bounded per-IP rate limiting (`429`), request body size limits (`413` for both `Content-Length` and chunked bodies), security response headers (CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`), note capacity cap + pagination, and JSON audit logs with sensitive headers redacted.
- `tests/app.security.test.ts`: Vitest suite covering response headers, malformed URLs (`GET //`), auth failure redaction, payload rejection, chunked and fixed-length `413` limits, rate-limit window resets, and store capacity bounds.
- `.semgrep/custom-rules.yml` and `examples/vulnerable-snippet.ts`: custom Semgrep rules for Node.js/TypeScript (`eval`, unsafe `exec`/`spawn(..., { shell: true })`, wildcard CORS with credentials, interpolated SQL) verified with `semgrep --test` on every run.
- `.gitleaks.toml`: Gitleaks configuration scanning the repository and git history with `--redact`.
- `Dockerfile`: multi-stage `node:22-alpine` build that strips `npm`, `npx`, `corepack`, and `yarn` from the runtime stage and runs as non-root `USER node`. Trivy scans the exported image tarball (`docker save`) so the scanner container never mounts `/var/run/docker.sock`.
- `.github/workflows/devsecops.yml` and `.gitlab-ci.yml`: CI definitions using the same pinned scanner image versions as the local script.

## Prerequisites

- Node.js 22+ and `pnpm`
- Docker Desktop (runs Gitleaks, Semgrep, Trivy, and the container build without global scanner installs)

## Quick start

```bash
pnpm install
pnpm test
```

Run all local security gates:

```bash
chmod +x scripts/run-security-checks.sh
./scripts/run-security-checks.sh
```

Run with `--demo` to also print the Semgrep findings caught on `examples/vulnerable-snippet.ts` (excluded from production builds and Docker images):

```bash
./scripts/run-security-checks.sh --demo
```

## Running the container locally

Bind to `127.0.0.1` so the plain HTTP development server is not exposed on your LAN:

```bash
export API_KEY="$(openssl rand -hex 24)"
docker build -t devsecops-node-pipeline:local .
docker run --rm -p 127.0.0.1:3000:3000 -e API_KEY="$API_KEY" devsecops-node-pipeline:local
```

Verify health and create a note:

```bash
curl -i http://127.0.0.1:3000/health
curl -i -X POST http://127.0.0.1:3000/api/notes \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $API_KEY" \
  -d '{"title":"Test alert","body":"Verified API key check","severity":"low"}'
```

## Limitations

- The API serves plain HTTP and expects TLS termination at a reverse proxy or ingress in production (HSTS only takes effect over HTTPS).
- Rate limiting and note storage live in memory per process; `getClientIp` uses `req.socket.remoteAddress` directly and does not trust `X-Forwarded-For` unless extended for a specific reverse proxy.
- The Trivy container image scan uses `--ignore-unfixed`, so unpatched upstream CVEs do not fail the gate.
- `Dockerfile` tracks `node:22-alpine` with `apk upgrade` to pick up Alpine security patches, trading bit-for-bit build reproducibility for patched base OS packages.
