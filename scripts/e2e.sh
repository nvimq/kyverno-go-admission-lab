#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

export KUBECONFIG="${KUBECONFIG:-${REPO_ROOT}/.kubeconfig}"
DEMO_NS="kyverno-lab-demo"

echo "=================================================================="
echo "    Kyverno + Go Admission Webhook End-to-End Test Suite         "
echo "=================================================================="

# Setup test namespace with webhook enablement label
echo "==> Setting up demo namespace '${DEMO_NS}'..."
kubectl create namespace "${DEMO_NS}" --dry-run=client -o yaml | kubectl apply -f -
kubectl label namespace "${DEMO_NS}" admission.kyverno-lab.io/enabled="true" --overwrite

# Clean up any leftover pods
kubectl delete pods --all -n "${DEMO_NS}" --grace-period=0 --force >/dev/null 2>&1 || true

PASS_COUNT=0
FAIL_COUNT=0
TOTAL_TESTS=0

declare -a RESULTS=()

record_result() {
  local id="$1"
  local name="$2"
  local expected="$3"
  local outcome="$4"
  local details="$5"

  TOTAL_TESTS=$((TOTAL_TESTS + 1))
  if [[ "${outcome}" == "PASS" ]]; then
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
  RESULTS+=("${id}|${name}|${expected}|${outcome}|${details}")
}

echo ""
echo "==> Running admission control test cases against kind cluster..."
echo ""

# -------------------------------------------------------------
# Test 1: Compliant Pod
# -------------------------------------------------------------
TEST_NAME="01-compliant-pod"
OUT=$(kubectl apply -n "${DEMO_NS}" -f "${REPO_ROOT}/examples/01-compliant-pod.yaml" 2>&1 || true)
if echo "${OUT}" | grep -q "created"; then
  record_result "01" "Compliant Pod" "Allow" "PASS" "Pod created successfully"
else
  record_result "01" "Compliant Pod" "Allow" "FAIL" "${OUT}"
fi

# -------------------------------------------------------------
# Test 2: Auto-Mutated Pod (No securityContext specified)
# -------------------------------------------------------------
TEST_NAME="02-auto-mutated-pod"
OUT=$(kubectl apply -n "${DEMO_NS}" -f "${REPO_ROOT}/examples/02-pod-auto-mutated.yaml" 2>&1 || true)
if echo "${OUT}" | grep -q "created"; then
  # Verify mutated values are present in live cluster
  POD_JSON=$(kubectl get pod auto-mutated-workload -n "${DEMO_NS}" -o json)
  
  RUN_AS_NON_ROOT=$(echo "${POD_JSON}" | jq -r '.spec.securityContext.runAsNonRoot')
  SECCOMP=$(echo "${POD_JSON}" | jq -r '.spec.securityContext.seccompProfile.type')
  PRIV_ESC=$(echo "${POD_JSON}" | jq -r '.spec.containers[0].securityContext.allowPrivilegeEscalation')
  RO_FS=$(echo "${POD_JSON}" | jq -r '.spec.containers[0].securityContext.readOnlyRootFilesystem')
  DROP_CAPS=$(echo "${POD_JSON}" | jq -r '.spec.containers[0].securityContext.capabilities.drop[]' | tr '\n' ' ')

  if [[ "${RUN_AS_NON_ROOT}" == "true" && "${SECCOMP}" == "RuntimeDefault" && "${PRIV_ESC}" == "false" && "${RO_FS}" == "true" && "${DROP_CAPS}" =~ "ALL" ]]; then
    record_result "02" "Auto-Mutated Pod" "Allow+Mutate" "PASS" "Mutated: runAsNonRoot=true, seccomp=RuntimeDefault, drop=ALL, roFS=true"
  else
    record_result "02" "Auto-Mutated Pod" "Allow+Mutate" "FAIL" "Missing expected mutations in live pod"
  fi
else
  record_result "02" "Auto-Mutated Pod" "Allow+Mutate" "FAIL" "${OUT}"
fi

# -------------------------------------------------------------
# Test 3: Deny Root User (spec.securityContext.runAsUser: 0)
# -------------------------------------------------------------
OUT=$(kubectl apply -n "${DEMO_NS}" -f "${REPO_ROOT}/examples/03-deny-root-user.yaml" 2>&1 || true)
if echo "${OUT}" | grep -qiE "root user|runAsUser: 0"; then
  record_result "03" "Deny Root User" "Deny" "PASS" "Blocked: runAsUser 0 forbidden"
else
  record_result "03" "Deny Root User" "Deny" "FAIL" "Unexpected output: ${OUT}"
fi

# -------------------------------------------------------------
# Test 4: Deny Privileged Container (privileged: true)
# -------------------------------------------------------------
OUT=$(kubectl apply -n "${DEMO_NS}" -f "${REPO_ROOT}/examples/04-deny-privileged.yaml" 2>&1 || true)
if echo "${OUT}" | grep -qiE "privileged: true"; then
  record_result "04" "Deny Privileged" "Deny" "PASS" "Blocked: privileged container forbidden"
else
  record_result "04" "Deny Privileged" "Deny" "FAIL" "Unexpected output: ${OUT}"
fi

# -------------------------------------------------------------
# Test 5: Deny Host Network (hostNetwork: true)
# -------------------------------------------------------------
OUT=$(kubectl apply -n "${DEMO_NS}" -f "${REPO_ROOT}/examples/05-deny-host-network.yaml" 2>&1 || true)
if echo "${OUT}" | grep -qiE "hostNetwork"; then
  record_result "05" "Deny Host Network" "Deny" "PASS" "Blocked: hostNetwork forbidden"
else
  record_result "05" "Deny Host Network" "Deny" "FAIL" "Unexpected output: ${OUT}"
fi

# -------------------------------------------------------------
# Test 6: Deny Latest Tag (Kyverno validation)
# -------------------------------------------------------------
OUT=$(kubectl apply -n "${DEMO_NS}" -f "${REPO_ROOT}/examples/06-deny-latest-tag.yaml" 2>&1 || true)
if echo "${OUT}" | grep -qiE "disallow-latest-tag|latest"; then
  record_result "06" "Deny Latest Tag" "Deny" "PASS" "Blocked: ':latest' tag rejected by Kyverno"
else
  record_result "06" "Deny Latest Tag" "Deny" "FAIL" "Unexpected output: ${OUT}"
fi

# -------------------------------------------------------------
# Test 7: Deny Missing Resources (Kyverno validation)
# -------------------------------------------------------------
OUT=$(kubectl apply -n "${DEMO_NS}" -f "${REPO_ROOT}/examples/07-deny-missing-resources.yaml" 2>&1 || true)
if echo "${OUT}" | grep -qiE "require-resource-limits|resource limits"; then
  record_result "07" "Deny Missing Limits" "Deny" "PASS" "Blocked: CPU/memory limits required by Kyverno"
else
  record_result "07" "Deny Missing Limits" "Deny" "FAIL" "Unexpected output: ${OUT}"
fi

# -------------------------------------------------------------
# Test 8: Deny Untrusted Registry (Kyverno validation)
# -------------------------------------------------------------
OUT=$(kubectl apply -n "${DEMO_NS}" -f "${REPO_ROOT}/examples/08-deny-untrusted-registry.yaml" 2>&1 || true)
if echo "${OUT}" | grep -qiE "restrict-image-registries|approved registry"; then
  record_result "08" "Deny Untrusted Registry" "Deny" "PASS" "Blocked: untrusted registry rejected by Kyverno"
else
  record_result "08" "Deny Untrusted Registry" "Deny" "FAIL" "Unexpected output: ${OUT}"
fi

# -------------------------------------------------------------
# Test 9: Deny Dangerous Capability (Go Webhook validation)
# -------------------------------------------------------------
OUT=$(kubectl apply -n "${DEMO_NS}" -f "${REPO_ROOT}/examples/09-deny-dangerous-cap.yaml" 2>&1 || true)
if echo "${OUT}" | grep -qiE "dangerous capability|SYS_ADMIN"; then
  record_result "09" "Deny Dangerous Cap" "Deny" "PASS" "Blocked: SYS_ADMIN rejected by Webhook"
else
  record_result "09" "Deny Dangerous Cap" "Deny" "FAIL" "Unexpected output: ${OUT}"
fi

# Clean up demo pods
kubectl delete pods --all -n "${DEMO_NS}" --grace-period=0 --force >/dev/null 2>&1 || true

echo ""
echo "=========================================================================================="
printf "%-4s | %-24s | %-12s | %-6s | %s\n" "ID" "TEST CASE" "EXPECTED" "STATUS" "DETAILS"
echo "------------------------------------------------------------------------------------------"
for r in "${RESULTS[@]}"; do
  IFS="|" read -r r_id r_name r_exp r_out r_det <<< "${r}"
  printf "%-4s | %-24s | %-12s | %-6s | %s\n" "${r_id}" "${r_name}" "${r_exp}" "${r_out}" "${r_det}"
done
echo "=========================================================================================="
echo "Total Tests: ${TOTAL_TESTS} | Passed: ${PASS_COUNT} | Failed: ${FAIL_COUNT}"
echo ""

if [[ ${FAIL_COUNT} -gt 0 ]]; then
  echo "[-] e2e test suite FAILED with ${FAIL_COUNT} errors."
  exit 1
fi

echo "[+] All e2e admission control tests PASSED successfully!"
exit 0
