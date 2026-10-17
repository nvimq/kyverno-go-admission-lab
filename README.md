# Kubernetes Multi-Layer Admission Control Lab (Kyverno + Go Mutating Webhook)

> Reference implementation, not client code.

This repository demonstrates defense-in-depth Kubernetes admission control by pairing a custom Go mutating webhook that injects hardened security defaults with declarative Kyverno validating policies that enforce container security standards and registry restrictions.

## What this proves

- Automated security context mutation: Demo step 2 (`02-pod-auto-mutated.yaml`) and Go unit test `TestMutatePod` prove automatic injection of `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `drop: ["ALL"]` capabilities, and `RuntimeDefault` seccomp profile without manual developer configuration.
- Immediate rejection of hazardous container flags: Demo steps 3, 4, 5, and 9 (`03-deny-root-user.yaml`, `04-deny-privileged.yaml`, `05-deny-host-network.yaml`, `09-deny-dangerous-cap.yaml`) and Go unit test `TestValidatePod` prove immediate 403 rejection for root users (`runAsUser: 0`), privileged containers, host network namespaces, and dangerous capabilities like `CAP_SYS_ADMIN`.
- Declarative organizational policy validation: Demo steps 6, 7, and 8 (`06-deny-latest-tag.yaml`, `07-deny-missing-resources.yaml`, `08-deny-untrusted-registry.yaml`) and Kyverno CLI test suites (`tests/kyverno/*`) prove offline and in-cluster enforcement of non-latest image tags, required CPU/memory limits, and registry allowlisting.
- Cluster scope safety and isolation: Unit test `TestHandler_HandleMutate/allow_non-pod_resources_without_mutation` and namespace selector configuration prove that control plane and system namespaces (`kube-system`, `kyverno`, `kyverno-lab`) are excluded from webhook interception to prevent cluster deadlocks.

## Architecture

```mermaid
flowchart TD
    Client([kubectl / CI/CD / GitOps]) -->|Pod CREATE| APIServer[kube-apiserver]

    subgraph AdmissionController [Kubernetes Admission Review Phase]
        subgraph Phase1 [Phase 1: Mutating Webhook - Go]
            Webhook[Go Mutating Webhook<br/>kyverno-lab-webhook]
            APIServer -->|AdmissionReview POST /mutate| Webhook
            Webhook -->|Check Invariants| InvariantCheck{Compliant?}
            InvariantCheck -->|No: hostNetwork, runAsUser: 0,<br/>privileged: true, CAP_SYS_ADMIN| Reject1[403 Forbidden]
            InvariantCheck -->|Yes: Omitted Defaults| Patcher[Generate RFC 6902 JSONPatch<br/>runAsNonRoot: true<br/>allowPrivilegeEscalation: false<br/>capabilities.drop: ALL<br/>seccomp: RuntimeDefault<br/>readOnlyRootFilesystem: true]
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

For more architectural details on webhook lifecycle, TLS bootstrapping, and failure domain boundaries, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/threat-model.md](docs/threat-model.md).

## Quickstart

### Prerequisites

Validate all required tools and daemon dependencies:
```bash
make prereqs
```
Each target checks only what it uses (`scripts/check-prereqs.sh lint|test|demo`); `make prereqs` checks all of them:

- `make lint`: `go`, `golangci-lint` (v2), `shellcheck`, `yamllint`, `hadolint`, `actionlint`
- `make test`: `go`, `kyverno` CLI
- `make demo`: `go`, `docker` (CLI and daemon), `kind`, `kubectl`, `helm`, `jq`

`kind`, `kubectl`, `helm` and `docker` are not needed for lint or test.

### Run the End-to-End Demo

Creates a kind cluster, installs Kyverno via Helm, deploys the Go mutating webhook with runtime TLS, and executes the 9 admission scenarios:
```bash
make demo
```

Expected output (from real run):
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

### Run Offline Tests

Executes Go unit tests with race detection, `go vet`, and Kyverno CLI policy tests without requiring a cluster:
```bash
make test
```

Expected output (from real run):
```
==> Running Go unit tests and race detection...
go test -race -v ./...
PASS
ok  	github.com/reference-implementations/kyverno-go-admission-lab/internal/admission	1.984s
ok  	github.com/reference-implementations/kyverno-go-admission-lab/internal/certs	1.771s

==> Running go vet...
go vet ./...

==> Running Kyverno CLI policy tests...
kyverno test tests/kyverno
Test Summary: 21 tests passed and 0 tests failed
```

### Clean Up

Tears down the kind cluster and removes local build and TLS artifacts:
```bash
make clean
```

## Repo layout

```
├── .editorconfig                  # Editor indentation and whitespace conventions
├── .github/actions/setup-tools/   # Composite action that installs Go, Kyverno CLI and linters for CI
├── .github/workflows/ci.yml       # CI: lint and test on push and pull request; kind demo only on manual dispatch
├── .gitignore                     # Git ignore rules for build, cluster, and TLS artifacts
├── .gitleaks.toml                 # Allowlists gitignored runtime artifacts (certs/, .kubeconfig) created by make demo
├── .golangci.yml                  # golangci-lint v2 config (CI and local version pinned to 2.13.2)
├── .tool-versions                 # Pinned CLI tool versions for local environment
├── .yamllint                      # Yamllint configuration with relaxed line lengths
├── Dockerfile                     # Distroless container image definition for the Go webhook
├── LICENSE                        # MIT License
├── Makefile                       # Developer targets: help, prereqs, lint, test, demo, clean
├── README.md                      # Project documentation and verification status
├── SECURITY.md                    # Security reporting policy and reference code disclaimer
├── cmd/
│   ├── certgen/                   # Standalone TLS certificate generator utility
│   └── webhook/                   # Mutating admission webhook entrypoint and server
├── deploy/
│   ├── kind-cluster.yaml          # Kind cluster configuration
│   ├── kyverno/                   # Kyverno Helm chart values
│   └── webhook/                   # Kubernetes manifests for the Go admission webhook
├── docs/
│   ├── ARCHITECTURE.md            # In-depth architectural design and admission lifecycle
│   └── threat-model.md            # STRIDE threat model and control mapping
├── examples/                      # Pod manifests for testing admission scenarios 01-09
├── internal/
│   ├── admission/                 # Webhook HTTP handlers, mutation logic, and invariants
│   └── certs/                     # Runtime TLS certificate generation library
├── policies/                      # Declarative Kyverno ClusterPolicy definitions
├── scripts/
│   ├── check-prereqs.sh           # Prerequisite validation script
│   ├── deploy-webhook.sh          # Webhook deployer with dynamic CA bundle injection
│   ├── e2e.sh                     # Automated admission test suite runner
│   └── generate-certs.sh          # Helper script to run certgen locally
└── tests/
    └── kyverno/                   # Offline Kyverno CLI test suites (21 test cases)
```

## Design decisions

- Imperative Go mutation paired with declarative Kyverno validation: Go generates RFC 6902 JSONPatch arrays and performs instant-fail invariant checks with sub-millisecond execution, while Kyverno handles organizational validation rules through declarative Kubernetes CRDs. Tradeoff: requires maintaining both a custom compiled webhook service and the Kyverno controller.
- Safe defaulting for read-only root filesystems: The webhook injects `readOnlyRootFilesystem: true` when omitted, but respects explicit `readOnlyRootFilesystem: false` without rejecting the request. Tradeoff: legacy applications needing root disk writes must explicitly declare the false flag and mount writable volumes.
- Scoped failure policy to eliminate cluster lockout risks: The mutating webhook runs with `failurePolicy: Fail` but targets only namespaces labeled `admission.kyverno-lab.io/enabled: "true"`, strictly excluding system namespaces (`kube-system`, `kyverno`, `kyverno-lab`). Tradeoff: unlabeled application namespaces do not receive automated mutation unless enrolled.
- Ephemeral runtime TLS certificate generation: Certificates for the webhook server are generated at runtime via the Go standard library (`crypto/x509`, `crypto/rsa`) and injected into the `MutatingWebhookConfiguration`. Tradeoff: avoids checking private keys into version control or requiring cert-manager in local testing, but requires cert rotation handling in long-lived production clusters.

## STATUS

| Command | Result | Date |
|---|---|---|
| `make clean` | Success (cluster deleted, local artifacts removed) | 2026-10-17 |
| `make demo` | Success (9 of 9 e2e admission test cases passed) | 2026-10-17 |
| `make test` | Success (Go unit tests with race detector passed, 21 Kyverno CLI tests passed) | 2026-10-17 |
| `make lint` | Success (go vet, golangci-lint, shellcheck, yamllint, hadolint, actionlint clean) | 2026-10-17 |
| `gitleaks detect --source . --no-git --no-banner` (tree) | Success (0 leaks found; runtime certs/ and .kubeconfig allowlisted in .gitleaks.toml, they are throwaway and gitignored) | 2026-10-17 |
| `gitleaks detect --source . --no-banner` (history) | Success (0 leaks found across git history) | 2026-10-17 |
| `actionlint .github/workflows/ci.yml` (workflow lint) | Success (0 warnings, schema and syntax valid) | 2026-10-17 |
| `scripts/check-prereqs.sh test` with PATH limited to `go` and `kyverno` (no kind, helm, kubectl, docker) | Passed; the `demo` profile with the same PATH failed and listed docker, kind, kubectl and helm as missing | 2026-10-17 |

### Not verified

- GitHub Actions workflows have not run on GitHub (validated only locally with actionlint and yamllint).
- Multi-replica webhook high availability under sustained API server load.
- Automated certificate renewal during zero-downtime rolling updates.

## Limitations

- No cryptographic image signature verification: The `disallow-latest-tag` policy requires explicit image tags or digests, but does not verify Cosign or Sigstore signatures. Image provenance verification requires configuring Kyverno `verifyImages` rules against an OIDC/Rekor instance.
- In-memory stateless webhook: The Go mutating webhook does not cache cluster state or communicate across nodes. High-throughput clusters require scaling webhook replicas with Horizontal Pod Autoscaling (HPA) and pod disruption budgets.
- Static registry allowlist: The allowed registry list is statically declared in `policies/restrict-image-registries.yaml`. Dynamic tenant allowlists require either Kyverno `PolicyException` CRDs or external data queries.

## License

MIT

Reference implementation, not client code.
