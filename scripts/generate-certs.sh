#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

CERTS_DIR="${REPO_ROOT}/certs"
mkdir -p "${CERTS_DIR}"

echo "==> Generating webhook TLS certificates via Go certgen..."
cd "${REPO_ROOT}"
go run cmd/certgen/main.go \
  -service kyverno-lab-webhook \
  -namespace kyverno-lab \
  -output-dir "${CERTS_DIR}"

echo "==> Certificates generated in ${CERTS_DIR}:"
ls -la "${CERTS_DIR}"
