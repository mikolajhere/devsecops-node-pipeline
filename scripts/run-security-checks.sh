#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_TAG="devsecops-node-pipeline:local"
DEMO_MODE="${1:-}"

cd "$ROOT_DIR"

echo "==> 1/5 Typecheck and Vitest security tests"
pnpm run typecheck
pnpm test

echo "==> 2/5 Secret scanning (Gitleaks via Docker)"
docker run --rm -v "$ROOT_DIR:/repo" ghcr.io/gitleaks/gitleaks:latest \
  detect --source /repo --config /repo/.gitleaks.toml --no-banner

echo "==> 3/5 SAST on src/ (Semgrep custom rules via Docker)"
docker run --rm -v "$ROOT_DIR:/src" semgrep/semgrep:latest \
  semgrep scan --error --metrics=off \
  --config /src/.semgrep/custom-rules.yml \
  /src/src

if [[ "$DEMO_MODE" == "--demo" ]]; then
  echo "==> [DEMO] Scanning examples/vulnerable-snippet.ts (expecting findings)"
  set +e
  docker run --rm -v "$ROOT_DIR:/src" semgrep/semgrep:latest \
    semgrep scan --metrics=off \
    --config /src/.semgrep/custom-rules.yml \
    /src/examples
  set -e
fi

echo "==> 4/5 Build hardened Docker image"
docker build -t "$IMAGE_TAG" .

echo "==> 5/5 Trivy filesystem/Dockerfile and container image scan"
docker run --rm -v "$ROOT_DIR:/repo" aquasec/trivy:latest \
  fs --scanners vuln,misconfig --severity HIGH,CRITICAL --exit-code 1 /repo

docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest \
  image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "$IMAGE_TAG"

echo "All security gates passed."
