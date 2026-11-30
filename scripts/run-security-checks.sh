#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_TAG="devsecops-node-pipeline:local"
DEMO_MODE="${1:-}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

GITLEAKS_IMAGE="ghcr.io/gitleaks/gitleaks:v8.30.1"
SEMGREP_IMAGE="semgrep/semgrep:1.186.0"
TRIVY_IMAGE="aquasec/trivy:0.76.2"

cd "$ROOT_DIR"

echo "==> 1/5 Typecheck and Vitest security tests"
pnpm run typecheck
pnpm test

echo "==> 2/5 Secret scanning (Gitleaks)"
docker run --rm -v "$ROOT_DIR:/repo:ro" "$GITLEAKS_IMAGE" \
  detect --source /repo --config /repo/.gitleaks.toml --redact --no-banner

echo "==> 3/5 SAST rule verification and src/ scan (Semgrep)"
docker run --rm -v "$ROOT_DIR:/src:ro" "$SEMGREP_IMAGE" \
  semgrep --test --config /src/.semgrep/custom-rules.yml /src/examples/vulnerable-snippet.ts

docker run --rm -v "$ROOT_DIR:/src:ro" "$SEMGREP_IMAGE" \
  semgrep scan --error --metrics=off \
  --config /src/.semgrep/custom-rules.yml \
  /src/src

if [[ "$DEMO_MODE" == "--demo" ]]; then
  echo "==> [DEMO] Scanning examples/vulnerable-snippet.ts (asserting non-zero exit)"
  set +e
  docker run --rm -v "$ROOT_DIR:/src:ro" "$SEMGREP_IMAGE" \
    semgrep scan --error --metrics=off \
    --config /src/.semgrep/custom-rules.yml \
    /src/examples
  DEMO_EXIT=$?
  set -e
  if [[ "$DEMO_EXIT" -eq 0 ]]; then
    echo "Error: expected Semgrep findings in examples/vulnerable-snippet.ts, got 0" >&2
    exit 1
  fi
fi

echo "==> 4/5 Build Docker image and export tar (no Docker socket mount for Trivy)"
docker build -t "$IMAGE_TAG" .
docker save -o "$TMP_DIR/image.tar" "$IMAGE_TAG"

echo "==> 5/5 Trivy filesystem/Dockerfile and image tar scan"
docker run --rm -v "$ROOT_DIR:/repo:ro" "$TRIVY_IMAGE" \
  fs --scanners vuln,misconfig --severity HIGH,CRITICAL --exit-code 1 /repo

docker run --rm -v "$TMP_DIR:/work:ro" "$TRIVY_IMAGE" \
  image --input /work/image.tar --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1

echo "All security gates passed."
