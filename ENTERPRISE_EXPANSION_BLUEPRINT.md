# Enterprise Expansion Blueprint (RTF)

This blueprint defines a concrete path to evolve RTF into an enterprise-grade, high-scale offensive security operations platform.

## North-star capabilities

1. Multi-tenant projects and workspaces.
2. Horizontally scalable task execution.
3. Real-time operations telemetry.
4. Resilient, resumable long-running pipelines.
5. Rich operator collaboration and reporting.
6. Extensible plugin ecosystem.

---

## Phase 1 — Foundation hardening (Weeks 1–2)

### 1. API maturity baseline
- ✅ `/api/v1` namespace and backward-compatible legacy routes.
- ✅ Optional API key enforcement (`X-API-Key`) via `api_keys` config.
- ✅ Consistent pagination contracts with metadata for large result sets.

### 2. Operational controls
- Add request ID middleware and per-request structured logs.
- Add global rate-limit and burst controls.
- Add configurable CORS allowlist (avoid wildcard in production).

### 3. Data durability
- Introduce schema migration framework (Alembic) and migration CI checks.
- Add periodic DB integrity checks and backup/restore command.

---

## Phase 2 — Scale architecture (Weeks 3–5)

### 1. Distributed execution plane
- Move module/workflow execution to worker queues (Redis + Celery/RQ/Arq).
- Add queue priorities, concurrency pools, and capacity-aware scheduling.
- Support retry policies with exponential backoff and jitter.

### 2. Artifact and evidence service
- Central artifact manager abstraction:
  - local FS backend
  - S3/minio backend
  - retention tiers
- Content-addressable storage + dedupe for large scan outputs.

### 3. Stateful pipeline checkpoints
- Persist per-step checkpoint state.
- Resume failed runs without restarting entire workflow.

---

## Phase 3 — Workflow intelligence (Weeks 6–8)

### 1. DAG workflow engine
- Replace linear pipelines with typed DAG definitions.
- Conditional branching and fan-out/fan-in primitives.
- Deterministic run graph with immutable execution manifest.

### 2. Dynamic targeting model
- Introduce target graph entities:
  - Asset
  - Service
  - Technology
  - Finding
  - Credential
- Enable dependency-aware module chaining based on discovered data.

### 3. Policy-driven execution
- Execution policies by workspace:
  - max runtime per run
  - max concurrent modules
  - approved module categories
  - resource quotas

---

## Phase 4 — Productization (Weeks 9–12)

### 1. Multi-tenant RBAC
- Organizations → Workspaces → Projects hierarchy.
- Role templates: owner, operator, analyst, viewer.
- Scoped API keys and token rotation.

### 2. Collaboration features
- Shared notes/timeline on jobs and findings.
- Tagging, assignment, SLA, and state transitions.
- Audit log for every mutation and execution trigger.

### 3. Reporting at scale
- Template engine for executive and technical reports.
- Delta reports between campaign snapshots.
- Exporters: JSON, Markdown, HTML, PDF.

---

## Phase 5 — Ecosystem and automation (Weeks 13+)

### 1. Plugin SDK
- Stable plugin API with semver compatibility.
- Plugin manifest, signing, trust policy, and dependency constraints.
- Public/private plugin registries.

### 2. Integration hub
- Inbound: webhooks, message bus triggers.
- Outbound: SIEM, ticketing, chatops, CMDB, vuln management.
- Bi-directional sync connectors with conflict resolution.

### 3. Analytics and optimization
- Operator efficiency metrics.
- Module efficacy metrics (signal/noise ratio).
- Automated recommendation engine for next-best workflow steps.

---

## Engineering tracks and deliverables

## A) Platform engineering
- API versioning policy and compatibility tests.
- Queue-based execution runtime and worker autoscaling.
- Artifact storage adapters + integrity validation.

## B) Data engineering
- Normalized schema for jobs/findings/evidence/artifacts.
- Timeseries/event stream for observability.
- Materialized views for dashboard performance.

## C) UX and operator tooling
- Real-time dashboard via SSE/WebSocket streams.
- Advanced filtering, faceted search, saved views.
- Bulk actions and campaign templates.

## D) Security and controls
- Secret provider integrations (Vault/KMS).
- Credential scoping and runtime redaction.
- Immutable audit trails and tamper-evident logs.

## E) DevEx and quality
- Monorepo task runner (`make`/`just`).
- CI/CD matrix with unit/integration/e2e and performance tests.
- Contract tests for module/plugin compatibility.

---

## KPI framework

### Scale KPIs
- Concurrent jobs supported per environment.
- Mean queue wait time at peak load.
- 95th percentile module runtime overhead.

### Reliability KPIs
- Successful run completion rate.
- Mean time to recovery after worker failure.
- Checkpoint resume success rate.

### Product KPIs
- Time from target onboarding to actionable findings.
- Analyst time spent per campaign report.
- False-positive trend by module family.

---

## Minimal viable enterprise cut (MVC-E)

A practical “power jump” release can include:
1. Versioned API + API keys + pagination metadata.
2. Queue-backed execution workers.
3. Artifact manager with retention policies.
4. DAG workflows with retries/checkpoints.
5. Workspace RBAC and audit logging.
6. Real-time dashboard event streaming.

This subset alone materially elevates RTF toward professional-platform operational scale.
