# Threat Model & Security Controls

## Scope & Target System

This threat model analyzes container admission control for multi-tenant or shared Kubernetes clusters running untrusted, third-party, or developer-authored container workloads.

## Threat Actors

| Actor Profile | Description & Capabilities | Motivation |
|---|---|---|
| **Compromised Developer Account** | Legitimate Kubernetes RBAC access to create Pods/Deployments in application namespaces. | Lateral movement, container escape, cryptocurrency mining, credential theft. |
| **Malicious CI/CD Pipeline** | Automated service account capable of deploying manifests. | Supply chain poisoning, persistence, infrastructure backdooring. |
| **Untrusted Upstream Registry** | Public image registry hosting typosquatted or malicious container images. | Remote code execution, credential exfiltration, trojan distribution. |
| **Curious / Negligent Insider** | Internal developer skipping security boilerplate for convenience. | Accidental cluster instability, running as root, cluster resource starvation. |

---

## Threat Matrix & Admission Controls

| Threat / Attack Vector | STRIDE | Risk | Admission Enforcement Layer | Mitigation Mechanism |
|---|---|---|---|---|
| **Container Breakout via Root User** (`runAsUser: 0`) | Elevation of Privilege | **Critical** | Go Webhook + Kyverno (`disallow-root-user`) | Rejected if `runAsUser == 0` or `runAsNonRoot == false`. Auto-injected `runAsNonRoot: true` if omitted. |
| **Host Namespace Escape** (`hostNetwork`, `hostPID`, `hostIPC`) | Elevation of Privilege / Information Disclosure | **Critical** | Go Webhook (`internal/admission/validator.go`) | Webhook immediately rejects Pod creation if any host namespace sharing flag is `true`. |
| **Privileged Container Execution** (`privileged: true`) | Elevation of Privilege | **Critical** | Go Webhook (`internal/admission/validator.go`) | Webhook returns 403 Forbidden if `privileged: true` is present on any container or initContainer. |
| **Privilege Escalation via SUID** (`allowPrivilegeEscalation: true`) | Elevation of Privilege | **High** | Go Webhook (`internal/admission/mutator.go`) | Rejected if set to `true`. Auto-injected to `false` when omitted. |
| **Dangerous Linux Capabilities** (`CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`, `CAP_ALL`) | Elevation of Privilege | **Critical** | Go Webhook (`internal/admission/validator.go`) | Webhook rejects any added capability matching dangerous allowlist. Container mutator automatically drops `ALL` capabilities by default. |
| **Runtime Filesystem Tampering** | Tampering | **Medium** | Go Webhook (`internal/admission/mutator.go`) | Auto-injects `readOnlyRootFilesystem: true` when omitted. Prevents in-memory modification of system binaries or dropping persistence backdoors. |
| **Supply Chain Tampering via Mutable `:latest` Tag** | Tampering / Repudiation | **High** | Kyverno (`disallow-latest-tag`) | Enforces immutable image tags or digests. Rejects `:latest` and untagged images. |
| **Untrusted Upstream Container Registry** | Spoofing / Tampering | **High** | Kyverno (`restrict-image-registries`) | Validates image origin against an enterprise allowlist (`docker.io`, `ghcr.io`, `quay.io`, `registry.k8s.io`, `internal-registry.example.com`). |
| **Noisy Neighbor / DoS via Resource Starvation** | Denial of Service | **High** | Kyverno (`require-resource-limits`) | Enforces mandatory CPU and memory `limits` on every container, preventing node OOM panics and scheduling starvation. |
| **Webhook Denial of Service / Cluster Lockout** | Denial of Service | **High** | Webhook Scoping (`MutatingWebhookConfiguration`) | Scopes webhook to enrolled application namespaces only. Strictly excludes `kube-system`, `kyverno`, and `kyverno-lab`. |

---

## Defense-in-Depth Comparison

| Layer | Responsibility | Failure Handling | Performance Characteristics |
|---|---|---|---|
| **Go Mutating Webhook** | Structural mutation, RFC 6902 JSONPatch generation, rapid rejection of hazardous container flags. | `failurePolicy: Fail` (scoped to enrolled namespaces only). | Sub-millisecond Go native execution, compiled static binary, zero runtime dependencies. |
| **Kyverno Validating Policies** | Declarative business logic, registry whitelist, organizational quota enforcement, audit reporting. | Enforce mode (blocks admission on mismatch). | Native Kubernetes CRDs, offline testable via `kyverno test` in CI pipelines before deployment. |
