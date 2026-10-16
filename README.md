# Kubernetes Multi-Layer Admission Control Lab (Kyverno + Go Mutating Webhook)

> **Notice**: Reference implementation, not client code. Built entirely on public Kubernetes admission review APIs, standard security benchmarks, and open-source tooling.

An enterprise reference implementation demonstrating **defense-in-depth admission control** on Kubernetes. This repository pairs a custom, high-performance Go mutating admission webhook with declarative Kyverno validating policies to enforce the Kubernetes Restricted Pod Security Standard, prevent supply chain poisoning, and eliminate misconfiguration risks.

---

## Architecture & Admission Flow

In Kubernetes, admission controllers execute in two strictly sequenced phases: **Mutating Webhooks** run first, followed by **Validating Webhooks**.

```mermaid
flowchart TD
    Client([kubectl / CI/CD / GitOps]) -->|Pod CREATE| APIServer[kube-apiserver]

    subgraph AdmissionController [Kubernetes Admission Review Phase]
        subgraph Phase1 [Phase 1: Mutating Webhook - Go]
            Webhook[Go Mutating Webhook<br/>kyverno-lab-webhook]
            APIServer -->|AdmissionReview POST /mutate| Webhook
            Webhook -->|Check Invariants| InvariantCheck{Compliant?}
            InvariantCheck -->|No: hostNetwork, runAsUser: 0,<br/>privileged: true, CAP_SYS_ADMIN| Reject1[403 Forbidden]
            InvariantCheck -->|Yes: Omitted Defaults| Patcher[Generate RFC 6902 JSONPatch<br/>• runAsNonRoot: true<br/>• allowPrivilegeEscalation: false<br/>• capabilities.drop: ALL<br/>• seccomp: RuntimeDefault<br/>• readOnlyRootFilesystem: true]
            Patcher -->|AdmissionResponse with Patch| APIServer
        end

        subgraph SchemaValidation [Schema Re-Validation]
            APIServer --> ApplyPatch[Apply JSONPatch to In-Memory Pod Object]
        end

        subgraph Phase2 [Phase 2: Validating Webhooks - Kyverno]
            ApplyPatch --> Kyverno[Kyverno Validating Engine]
            Kyverno --> Pol1{disallow-latest-tag}
            Kyverno --> Pol2{require-resource-limits}
            Kyverno --> Pol3{restrict-image-registries}
            Kyverno --> Pol4{require-run-as-non-root}
            Kyverno --> Pol5{disallow-root-user}
            
            Pol1 -->|Violated| Reject2[Admission Denied]
            Pol2 -->|Violated| Reject2
            Pol3 -->|Violated| Reject2
            Pol4 -->|Violated| Reject2
            Pol5 -->|Violated| Reject2
        end
    end

    Kyverno -->|All Passed| Etcd[(etcd / Persistent Storage)]
    Reject1 --> Client
    Reject2 --> Client
```

### Why Pair a Custom Go Webhook with Kyverno?

| Dimension | Go Mutating Webhook | Kyverno Validating Engine |
|---|---|---|
| **Primary Role** | Auto-remediation & rapid rejection of hazardous container flags. | Declarative organizational policy enforcement & compliance audits. |
| **Developer Experience** | Developers write standard, clean manifests; the webhook automatically injects required security boilerplate (`runAsNonRoot`, `drop: ALL`, `readOnlyRootFilesystem`, `seccompProfile`). | Developers receive clear, actionable rejection messages when organizational boundaries (quotas, image tags, registries) are violated. |
| **Performance** | Compiled Go binary, sub-millisecond execution, zero runtime dependencies. | Policy evaluations powered by Kubernetes CEL / JMESPath engine. |
| **Testing** | Standard Go table-driven unit tests with race detection (`go test -race`). | Declarative offline testing using the Kyverno CLI (`kyverno test`). |

---

## Policies Enforced

### 1. Go Mutating Admission Webhook (`cmd/webhook`)
- **Interception Target**: `Pod CREATE` events in namespaces labeled `admission.kyverno-lab.io/enabled: "true"`.
- **Immediate Rejections**:
  - `hostNetwork: true`, `hostPID: true`, `hostIPC: true`
  - Explicit root user: `spec.securityContext.runAsUser: 0` or container `runAsUser: 0`
  - Explicit non-root disabled: `runAsNonRoot: false`
  - Privileged containers: `privileged: true`
  - Privilege escalation: `allowPrivilegeEscalation: true`
  - Dangerous capabilities: `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_RAWIO`, `SYS_BOOT`, `SYS_MODULE`, `DAC_OVERRIDE`, `NET_RAW`, `ALL`.
- **Automated Mutations (RFC 6902 JSONPatch)** without overriding explicit safe values:
  - Injects `spec.securityContext.runAsNonRoot: true`
  - Injects `spec.securityContext.seccompProfile: { type: "RuntimeDefault" }`
  - Injects `containers[*].securityContext.allowPrivilegeEscalation: false`
  - Injects `containers[*].securityContext.runAsNonRoot: true`
  - Injects `containers[*].securityContext.capabilities.drop: ["ALL"]`
  - Injects `containers[*].securityContext.readOnlyRootFilesystem: true` (defaults to true; explicit `false` is preserved for apps needing local writes).
  - Handles `containers`, `initContainers`, and `ephemeralContainers`.

### 2. Kyverno ClusterPolicies (`policies/`)
- `disallow-root-user.yaml`: Blocks any pod where `runAsUser: 0` or `runAsNonRoot: false` is configured.
- `require-run-as-non-root.yaml`: Requires `runAsNonRoot: true` at either the pod level or container level (automatically satisfied when the Go mutating webhook runs first!).
- `disallow-latest-tag.yaml`: Prohibits `:latest` tags or untagged images across all containers.
- `require-resource-limits.yaml`: Mandates both CPU and memory limits on every container to prevent cluster resource exhaustion.
- `restrict-image-registries.yaml`: Restricts image downloads to an enterprise allowlist (`docker.io`, `ghcr.io`, `quay.io`, `registry.k8s.io`, `internal-registry.example.com`).

#### How to Customize the Registry Allowlist
Edit `policies/restrict-image-registries.yaml`:
```yaml
pattern:
  spec:
    containers:
    - image: "docker.io/* | ghcr.io/* | my-custom-registry.corp/*"
```
Re-run offline tests with `make test-kyverno` and apply with `kubectl apply -f policies/restrict-image-registries.yaml`.

---

## Project Structure

```
├── .github/workflows/ci.yml       # GitHub Actions CI workflow (unit tests, Kyverno CLI, kind e2e)
├── .gitignore                     # Git ignore rules (certs, keys, binaries, kubeconfig, etc.)
├── LICENSE                        # MIT License
├── Makefile                       # Developer automation: test, build, cluster, demo, clean
├── README.md                      # Architecture, quickstart, verification evidence
├── Dockerfile                     # Minimal distroless non-root container image for webhook
├── cmd/
│   ├── webhook/main.go            # Webhook server entrypoint with graceful shutdown & TLS
│   └── certgen/main.go            # Runtime TLS certificate generator (Go crypto/x509)
├── deploy/
│   ├── kind-cluster.yaml          # Kind cluster specification (kindest/node:v1.36.1)
│   ├── kyverno/values.yaml        # Lightweight Kyverno helm values for local test
│   └── webhook/                   # Webhook manifests (Namespace, RBAC, Service, Deployment, WebhookConfig)
├── docs/
│   ├── architecture.md            # In-depth architectural design & failure modes
│   └── threat-model.md            # Threat actors, attack surface, and control matrix
├── examples/                      # Validation and mutation manifests for e2e test suite
│   ├── 01-compliant-pod.yaml      # Compliant pod (allowed)
│   ├── 02-pod-auto-mutated.yaml   # Bare pod (auto-mutated with restricted securityContext)
│   ├── 03-deny-root-user.yaml     # Explicit runAsUser: 0 (blocked)
│   ├── 04-deny-privileged.yaml    # Privileged container (blocked)
│   ├── 05-deny-host-network.yaml  # hostNetwork: true (blocked)
│   ├── 06-deny-latest-tag.yaml    # Image with :latest tag (blocked by Kyverno)
│   ├── 07-deny-missing-resources.yaml # Missing CPU/memory limits (blocked by Kyverno)
│   ├── 08-deny-untrusted-registry.yaml# Untrusted registry (blocked by Kyverno)
│   └── 09-deny-dangerous-cap.yaml # CAP_SYS_ADMIN added (blocked by Webhook)
├── internal/
│   ├── admission/                 # Webhook handlers, JSONPatch generator, validator
│   └── certs/                     # TLS CA & server certificate generation logic
├── policies/                      # Production Kyverno ClusterPolicies
├── scripts/
│   ├── generate-certs.sh          # Cert generation script
│   ├── deploy-webhook.sh          # Webhook deployer with dynamic caBundle injection
│   └── e2e.sh                     # Automated end-to-end verification script
└── tests/kyverno/                 # Offline Kyverno CLI test suites (21 pass/fail test cases)
```

---

## Prerequisites

- **Docker** 20.10+ (Docker Desktop or Colima)
- **Kind** v0.20.0+
- **Kubectl** v1.28+
- **Helm** v3.12+
- **Go** 1.24+ (tested on Go 1.27)
- **Kyverno CLI** v1.12+ (tested on v1.19.1)
- **jq** 1.6+

---

## Quickstart

### 1. Run Offline Tests (No Cluster Required)
Executes Go unit tests with race detection, `go vet`, and all Kyverno CLI offline policy tests:
```bash
make test
```

### 2. Run Full End-to-End Demo
Creates an isolated Kind cluster, installs Kyverno via Helm, applies policies, builds and deploys the Go mutating webhook with runtime TLS, runs 9 real-world admission test cases, and outputs a test report:
```bash
make demo
```

### 3. Clean Up
Tears down the Kind cluster and deletes local build and TLS artifacts:
```bash
make clean
```

---

## What It Proves

1. **Defense-in-Depth Implementation**: Demonstrates how imperative mutation (Go) and declarative validation (Kyverno) cooperate to achieve zero-trust container security without developer friction.
2. **Cluster Safety & Zero-Brick Guarantee**: The mutating webhook enforces `failurePolicy: Fail` strictly scoped to labeled application namespaces (`admission.kyverno-lab.io/enabled: "true"`), while explicitly excluding control plane and system namespaces (`kube-system`, `kube-public`, `kyverno`, `kyverno-lab`).
3. **Reproducible Security Testing**: Proves that policies can be tested offline in CI pipelines via `kyverno test` before deployment, catching regressions without requiring a live cluster.
4. **Supply Chain Hardening**: Automatically drops all capabilities, blocks privileged escalation, enforces read-only root filesystems, rejects mutable image tags, and restricts registries to verified enterprise domains.

---

## Honest Limitations

- **Image Digest Verification**: The `disallow-latest-tag` policy requires explicit tags or digests, but does not verify Cosign / Sigstore cryptographic signatures. For signature verification, integrate Kyverno's `verifyImages` rule with a Sigstore Rekor/Fulcio instance.
- **In-Memory Caching in Webhook**: The Go webhook is stateless and relies on the Kubernetes API server for object fetching. Under extreme API load (>2000 pod creations/sec), scaling the webhook deployment with horizontal pod autoscaling (HPA) and topology spread constraints is recommended.
- **Dynamic Registry Whitelists**: The registry allowlist is statically declared in `policies/restrict-image-registries.yaml`. Dynamic team-level exemptions require either Kyverno `PolicyException` CRDs or external context queries.

---

## STATUS

The test suites and end-to-end demo were executed and verified on a local workstation (macOS Darwin 25.6.0 arm64, Docker Desktop, Go 1.27.1, Kyverno 1.19.1).

### 1. Offline Tests (`make test`)
```
==> Running Go unit tests and race detection...
go test -race -v ./...
=== RUN   TestHandler_HandleMutate
--- PASS: TestHandler_HandleMutate (0.01s)
=== RUN   TestMutatePod
--- PASS: TestMutatePod (0.00s)
=== RUN   TestValidatePod
--- PASS: TestValidatePod (0.00s)
=== RUN   TestGenerateWebhookCertificates
--- PASS: TestGenerateWebhookCertificates (0.12s)
PASS
ok  	github.com/reference-implementations/kyverno-go-admission-lab/internal/admission	1.567s
ok  	github.com/reference-implementations/kyverno-go-admission-lab/internal/certs	1.410s

==> Running go vet...
go vet ./... (Clean - 0 warnings)

==> Running Kyverno CLI policy tests...
kyverno test tests/kyverno
Test Summary: 21 tests passed and 0 tests failed
```

### 2. Live Cluster End-to-End Test (`make demo`)
Observed output from `scripts/e2e.sh` on the real Kind cluster:
```
==========================================================================================
ID   | TEST CASE                | EXPECTED     | STATUS | DETAILS
------------------------------------------------------------------------------------------
01   | Compliant Pod            | Allow        | PASS   | Pod created successfully
02   | Auto-Mutated Pod         | Allow+Mutate | PASS   | Mutated: runAsNonRoot=true, seccomp=RuntimeDefault, drop=ALL, roFS=true
03   | Deny Root User           | Deny         | PASS   | Blocked: runAsUser 0 forbidden
04   | Deny Privileged          | Deny         | PASS   | Blocked: privileged container forbidden
05   | Deny Host Network        | Deny         | PASS   | Blocked: hostNetwork forbidden
06   | Deny Latest Tag          | Deny         | PASS   | Blocked: ':latest' tag rejected by Kyverno
07   | Deny Missing Limits      | Deny         | PASS   | Blocked: CPU/memory limits required by Kyverno
08   | Deny Untrusted Registry  | Deny         | PASS   | Blocked: untrusted registry rejected by Kyverno
09   | Deny Dangerous Cap       | Deny         | PASS   | Blocked: SYS_ADMIN rejected by Webhook
==========================================================================================
Total Tests: 9 | Passed: 9 | Failed: 0

[+] All e2e admission control tests PASSED successfully!
```

### 3. Teardown Verification (`make clean`)
```
==> Tearing down kind cluster 'kyverno-lab'...
Deleting cluster "kyverno-lab" ...
Deleted nodes: ["kyverno-lab-control-plane"]
==> Cleaning local build and TLS artifacts...
[+] Clean complete.
```
Verified with `kind get clusters` and `docker ps`: zero leftover clusters or containers from this lab.

### 4. Secret & Leak Detection (`gitleaks`)
```bash
gitleaks detect --source . --no-banner
gitleaks detect --source . --no-git --no-banner
```
Outcome: `no leaks found` (0 commits, 0 tree leaks).
