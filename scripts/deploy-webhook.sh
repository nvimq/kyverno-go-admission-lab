#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

export KUBECONFIG="${KUBECONFIG:-${REPO_ROOT}/.kubeconfig}"
echo "==> Ensuring TLS certificates are generated..."
"${SCRIPT_DIR}/generate-certs.sh"

CA_BUNDLE=$(cd "${REPO_ROOT}" && go run cmd/certgen/main.go -service kyverno-lab-webhook -namespace kyverno-lab -print-ca-bundle)

echo "==> Creating webhook namespace..."
kubectl apply -f "${REPO_ROOT}/deploy/webhook/00-namespace.yaml"

echo "==> Creating / updating webhook TLS secret..."
kubectl create secret tls kyverno-lab-webhook-certs \
  --namespace kyverno-lab \
  --cert="${REPO_ROOT}/certs/tls.crt" \
  --key="${REPO_ROOT}/certs/tls.key" \
  --dry-run=client -o yaml | kubectl apply -f -

echo "==> Deploying RBAC, Service, and Deployment..."
kubectl apply -f "${REPO_ROOT}/deploy/webhook/10-rbac.yaml"
kubectl apply -f "${REPO_ROOT}/deploy/webhook/20-service.yaml"
kubectl apply -f "${REPO_ROOT}/deploy/webhook/30-deployment.yaml"

echo "==> Injecting caBundle into MutatingWebhookConfiguration..."
export CA_BUNDLE
sed "s|\${CA_BUNDLE}|${CA_BUNDLE}|g" "${REPO_ROOT}/deploy/webhook/40-webhook-configuration.yaml.tpl" | kubectl apply -f -

echo "==> Waiting for webhook deployment to become ready..."
kubectl rollout status deployment/kyverno-lab-webhook -n kyverno-lab --timeout=180s

echo "==> Mutating admission webhook successfully deployed!"
