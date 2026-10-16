# Architecture & Admission Control Design

## Overview

This repository demonstrates an enterprise-grade, defense-in-depth Kubernetes admission control architecture combining two complementary paradigms:

1. **Imperative Mutating Admission Webhook (Go)**: A lightweight, custom admission controller that enforces baseline invariants, auto-remediates omissions by injecting hardened `securityContext` defaults via RFC 6902 JSONPatch, and rejects blatantly dangerous configurations before validation.
2. **Declarative Policy Engine (Kyverno)**: Cluster-wide validation policies written in standard Kubernetes Custom Resources (`ClusterPolicy`) that enforce organizational guardrails (registry allowlisting, disallowing mutable `:latest` tags, and enforcing CPU/memory quotas).

```mermaid
flowchart TD
    Client([kubectl / CI/CD / GitOps]) -->|Pod CREATE| APIServer[kube-apiserver]

    subgraph AdmissionController [Kubernetes Admission Review Phase]
        subgraph Phase1 [Phase 1: Mutating Webhooks]
            Webhook[Go Mutating Webhook<br/>kyverno-lab-webhook]
            APIServer -->|AdmissionReview POST /mutate| Webhook
            Webhook -->|Check Safety Invariants| InvariantCheck{Compliant?}
            InvariantCheck -->|No: hostNetwork, runAsUser: 0,<br/>privileged, CAP_SYS_ADMIN| Reject1[403 Forbidden]
            InvariantCheck -->|Yes| Patcher[Compute JSONPatch<br/>runAsNonRoot: true<br/>allowPrivilegeEscalation: false<br/>drop: ALL<br/>seccomp: RuntimeDefault<br/>readOnlyRootFilesystem: true]
            Patcher -->|AdmissionResponse with JSONPatch| APIServer
        end

        subgraph SchemaValidation [Schema & Mutation Application]
            APIServer --> ApplyPatch[Apply JSONPatch to In-Memory Pod Object]
        end

        subgraph Phase2 [Phase 2: Validating Webhooks]
            ApplyPatch --> Kyverno[Kyverno Validating Webhook]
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

---

## Admission Lifecycle & Interplay

Kubernetes executes admission controllers in two strictly sequential phases:

### Phase 1: Mutating Phase
1. The API server sends an `AdmissionReview` request to `kyverno-lab-webhook` on endpoint `POST /mutate`.
2. The webhook handler (`internal/admission/handler.go`) runs validation checks against the Pod specification:
   - If the pod requests `hostNetwork`, `hostPID`, `hostIPC`, explicit `runAsUser: 0`, explicit `runAsNonRoot: false`, `privileged: true`, `allowPrivilegeEscalation: true`, or dangerous capabilities (`SYS_ADMIN`, `NET_ADMIN`, `ALL`, `SYS_PTRACE`, `SYS_MODULE`, etc.), it immediately responds with `Allowed: false` and HTTP status 403 Forbidden.
   - If the pod is compliant, the mutator (`internal/admission/mutator.go`) checks which security attributes are missing and injects restricted defaults:
     - `spec.securityContext.runAsNonRoot: true`
     - `spec.securityContext.seccompProfile: { type: "RuntimeDefault" }`
     - `containers[*].securityContext.allowPrivilegeEscalation: false`
     - `containers[*].securityContext.runAsNonRoot: true`
     - `containers[*].securityContext.capabilities.drop: ["ALL"]`
     - `containers[*].securityContext.readOnlyRootFilesystem: true` (if omitted)
     - `containers[*].securityContext.seccompProfile: { type: "RuntimeDefault" }`
3. The webhook returns an RFC 6902 JSONPatch. The API server applies the patch to the in-memory object.

### Phase 2: Validating Phase
1. After mutation is finalized, validating webhooks are invoked.
2. Kyverno receives the **already-mutated** Pod object.
3. Because the mutating webhook already injected `runAsNonRoot: true`, Kyverno's `require-run-as-non-root` policy **automatically passes** for standard developer pods! Developers do not need to memorize verbose boilerplate security contexts.
4. Kyverno validates remaining organizational constraints:
   - Does the container specify explicit CPU and memory resource limits?
   - Is the image tag explicit, immutable, and not `:latest`?
   - Does the container image originate from an approved enterprise registry?
   - Does the container explicitly run as root?
5. If any validation rule fails, Kyverno rejects the admission request with an informative error message.

---

## Key Design Decisions

### 1. `readOnlyRootFilesystem` Defaulting Strategy
- **Decision**: Default `readOnlyRootFilesystem: true` when omitted, but honor explicit `readOnlyRootFilesystem: false` without rejecting.
- **Rationale**: Immutability of the container root filesystem prevents runtime tampering, persistence of injected malware, and unauthorized package installations. However, certain legacy workloads or third-party containers write logs, temp files, or caches to local paths. By allowing workloads to explicitly opt out with `readOnlyRootFilesystem: false`, teams can onboard legacy services while ensuring all new or unconfigured workloads are secure by default. Workloads using `readOnlyRootFilesystem: true` can mount `emptyDir` volumes at `/tmp` or application cache directories.

### 2. Failure Policy & Cluster Safety (Zero Brick Risk)
- **Decision**: `failurePolicy: Fail` combined with strict `namespaceSelector` exclusions.
- **Rationale**: Setting `failurePolicy: Ignore` weakens security because an outage or restart of the webhook would allow non-compliant workloads into the cluster. However, setting `failurePolicy: Fail` cluster-wide creates a circular dependency: if the webhook pod restarts or control plane nodes reboot, the API server cannot admit new webhook pods, bricking the cluster.
- **Mitigation**:
  1. `namespaceSelector` explicitly matches only namespaces with label `admission.kyverno-lab.io/enabled: "true"`.
  2. Critical system namespaces (`kube-system`, `kube-public`, `kube-node-lease`, `kyverno`, and `kyverno-lab`) are strictly excluded via `matchExpressions`.
  3. Webhook pods themselves run in `kyverno-lab` and are never subject to their own admission checks.

### 3. Mutual TLS & Runtime Certificate Generation
- **Decision**: TLS certificates for the webhook server are generated at runtime via Go standard library (`crypto/x509`, `crypto/rsa`).
- **Rationale**: Storing private keys or certificates in git violates supply chain security standards. The runtime cert generator produces a cryptographically signed CA and server certificate with proper Subject Alternative Names (`kyverno-lab-webhook.kyverno-lab.svc`, `kyverno-lab-webhook.kyverno-lab.svc.cluster.local`, `localhost`). The CA bundle is dynamically injected into the `MutatingWebhookConfiguration` upon deployment.
