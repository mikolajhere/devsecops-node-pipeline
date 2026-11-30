# devsecops-node-pipeline

A small Node.js/TypeScript HTTP API built to test a full DevSecOps pipeline locally and in CI (GitHub Actions and GitLab CI). The repository combines application-level security controls, a hardened multi-stage container image, and automated scanners for code, secrets, misconfigurations, and CVEs.

## What is inside

- **Application (`src/`):** zero-dependency TypeScript HTTP API with strict JSON payload validation, prototype pollution checks, constant-time API key comparison (`crypto.timingSafeEqual`), per-IP rate limiting (`429`), request body size limits (`413`), security response headers (CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`), and structured JSON audit logs that redact sensitive headers.
- **Security tests (`tests/app.security.test.ts`):** Vitest integration tests verifying headers, authentication failure logging/redaction, payload rejection, body size limits, and rate limiting.
- **SAST (`.semgrep/custom-rules.yml`):** custom Semgrep rules targeting Node.js/TypeScript injection and misconfiguration patterns (`eval`, unsafe `exec`, wildcard CORS with credentials, concatenated SQL).
- **Secret scanning (`.gitleaks.toml`):** Gitleaks configuration scanning the repository and git history.
- **Container and dependency scanning (`Dockerfile`, Trivy):** pinned `node:22.15.0-alpine` multi-stage build running as non-root `USER node`, scanned for HIGH/CRITICAL CVEs and Dockerfile misconfigurations.
- **CI pipelines:** ready-to-use workflows for GitHub Actions (`.github/workflows/devsecops.yml`) and GitLab CI (`.gitlab-ci.yml`).

## Prerequisites

- Node.js 22+ and `pnpm`
- Docker Desktop (used to run Gitleaks, Semgrep, Trivy, and the container build without installing each scanner globally)

## Quick start

```bash
pnpm install
pnpm test
```

Run the full local security gate (tests, Gitleaks, Semgrep, Docker build, Trivy):

```bash
chmod +x scripts/run-security-checks.sh
./scripts/run-security-checks.sh
```

To see Semgrep catch real findings on the intentionally vulnerable demo file (`examples/vulnerable-snippet.ts`, excluded from production builds):

```bash
./scripts/run-security-checks.sh --demo
```

## Running the container

```bash
export API_KEY="$(openssl rand -hex 24)"
docker build -t devsecops-node-pipeline:local .
docker run --rm -p 3000:3000 -e API_KEY="$API_KEY" devsecops-node-pipeline:local
```

Check health and create a note:

```bash
curl -i http://127.0.0.1:3000/health
curl -i -X POST http://127.0.0.1:3000/api/notes \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $API_KEY" \
  -d '{"title":"Test alert","body":"Verified API key check","severity":"low"}'
```
