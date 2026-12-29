# Rule Catalog: `kubernetes-v1` (v1.0.0)

Slice 2 Kubernetes rule pack v1 — **14 deterministic, stable-ID Kubernetes rules** (`KIAC-K8S-001` through `KIAC-K8S-014`) evaluating workloads, RBAC, and NetworkPolicy manifests into the shared Findings Envelope v0 shape.

> Rule IDs use the `KIAC-` prefix owned by `koality-iac-scanner`. They are **not** interchangeable with Checkov `CKV_K8S_*` or Trivy `KSV*` IDs.

## Evaluation Semantics

- **`pass`** — explicitly configured securely (no finding emitted).
- **`fail`** — explicitly misconfigured (emits `confidence: "high"`, triggers exit code `1`).
- **`unknown`** — required attribute omitted or malformed (emits `confidence: "low"`, does **not** fail exit code).
- Workload rules evaluate across `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, and `CronJob`, inspecting `containers`, `initContainers`, and `ephemeralContainers` with precedence `fail > unknown > pass`.

## Checkov / Trivy Cross-Run Status

- Checkov and Trivy binaries are **not installed** in this development host environment; automated cross-run comparison was not executed and no upstream results are fabricated.

## Rules

| Rule ID | Version | Severity | Title | Kubernetes Kind(s) | CIS Kubernetes v1.8 |
| --- | --- | --- | --- | --- | --- |
| `KIAC-K8S-001` | `1.0.0` | `high` | Container does not run privileged | Workloads | 5.2.1 |
| `KIAC-K8S-002` | `1.0.0` | `high` | Container disallows privilege escalation | Workloads | 5.2.5 |
| `KIAC-K8S-003` | `1.0.0` | `high` | Container runs as non-root user | Workloads | 5.2.6 |
| `KIAC-K8S-004` | `1.0.0` | `medium` | Container uses read-only root filesystem | Workloads | N/A |
| `KIAC-K8S-005` | `1.0.0` | `high` | Pod does not share host network namespace | Workloads | 5.2.4 |
| `KIAC-K8S-006` | `1.0.0` | `high` | Pod does not share host PID namespace | Workloads | 5.2.2 |
| `KIAC-K8S-007` | `1.0.0` | `high` | Pod does not share host IPC namespace | Workloads | 5.2.3 |
| `KIAC-K8S-008` | `1.0.0` | `medium` | Container defines CPU and memory limits | Workloads | N/A |
| `KIAC-K8S-009` | `1.0.0` | `high` | Container image tag is pinned | Workloads | N/A |
| `KIAC-K8S-010` | `1.0.0` | `medium` | Container drops ALL Linux capabilities (and `capabilities.add` is empty/omitted) | Workloads | 5.2.9 |
| `KIAC-K8S-011` | `1.0.0` | `critical` | RBAC role disallows wildcard permissions | `Role`, `ClusterRole` | 5.1.3 |
| `KIAC-K8S-012` | `1.0.0` | `critical` | RBAC binding avoids cluster-admin role | `RoleBinding`, `ClusterRoleBinding` | 5.1.1 |
| `KIAC-K8S-013` | `1.0.0` | `high` | NetworkPolicy restricts ingress sources | `NetworkPolicy` | 5.3.2 |
| `KIAC-K8S-014` | `1.0.0` | `medium` | Service account token automount disabled | Workloads | 5.1.6 |
