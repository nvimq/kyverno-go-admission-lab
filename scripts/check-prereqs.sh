#!/usr/bin/env bash
set -euo pipefail

missing=0

check_tool() {
  local tool="$1"
  local install_cmd="$2"
  local ver_cmd="$3"

  if ! command -v "${tool}" >/dev/null 2>&1; then
    printf "  %-15s [MISSING] -> install: %s\n" "${tool}" "${install_cmd}"
    missing=$((missing + 1))
    return
  fi

  local version
  version=$(eval "${ver_cmd}" 2>&1 | head -n 1)
  printf "  %-15s [OK] (%s)\n" "${tool}" "${version}"
}

echo "Checking prerequisites for kyverno-go-admission-lab..."

check_tool "go" "brew install go" "go version | awk '{print \$3}'"
check_tool "docker" "brew install --cask docker" "docker --version | awk '{print \$3}' | tr -d ','"

if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    printf "  %-15s [OK] (daemon reachable)\n" "docker daemon"
  else
    printf "  %-15s [MISSING] -> ensure Docker Desktop / daemon is running\n" "docker daemon"
    missing=$((missing + 1))
  fi
fi

check_tool "kind" "brew install kind" "kind version | awk '{print \$2}'"
check_tool "kubectl" "brew install kubectl" "kubectl version --client 2>/dev/null | head -n 1 | awk '{print \$3}'"
check_tool "helm" "brew install helm" "helm version --short"
check_tool "kyverno" "brew install kyverno" "kyverno version 2>&1 | head -n 1 | awk '{print \$2}'"
check_tool "jq" "brew install jq" "jq --version 2>&1 | head -n 1"
check_tool "openssl" "brew install openssl" "openssl version 2>&1 | awk '{print \$2}'"
check_tool "shellcheck" "brew install shellcheck" "shellcheck --version | awk '/version:/ {print \$2}'"
check_tool "actionlint" "brew install actionlint" "actionlint -version 2>&1 | head -n 1 | awk '{print \$1}'"
check_tool "hadolint" "brew install hadolint" "hadolint --version | awk '{print \$NF}'"
check_tool "yamllint" "brew install yamllint" "yamllint --version | awk '{print \$NF}'"
check_tool "golangci-lint" "brew install golangci-lint" "golangci-lint version 2>/dev/null | head -n 1 | awk '{print \$4}'"

if [ "${missing}" -ne 0 ]; then
  echo ""
  echo "Error: ${missing} required prerequisite(s) missing."
  exit 1
fi

echo "All prerequisites satisfied."
