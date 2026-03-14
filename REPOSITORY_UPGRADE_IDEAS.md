# Repository Upgrade Ideas for RedTeam Framework

This document lists practical, high-impact improvements to evolve this project from a strong prototype into a more production-ready platform.

## 1) Priority quick wins (1–2 days each)

### 1.1 Move to `pyproject.toml` + pinned dependency groups
- Replace ad-hoc `requirements.txt` with a modern packaging layout:
  - runtime deps
  - dev deps (pytest, linters, formatters, type checkers)
  - optional extras (`api`, `dashboard`, `aws`, etc.)
- Add lockfile-driven installs for reproducibility.

### 1.2 Add quality gates in CI
- Add GitHub Actions (or equivalent) with:
  - `pytest`
  - `ruff` (lint)
  - `black` (format check)
  - `mypy` (strictness can start gradually)
- Fail fast on style and typing regressions.

### 1.3 Harden CLI input UX
- Add schema-driven validation for `--options` JSON payloads in `rtf.py` to provide friendly errors.
- Add shell completion support and command aliases for high-frequency workflows.

### 1.4 Add module execution timeouts/retries policy
- Centralize retry/backoff for transient tool failures (network failures, rate limits, DNS failures).
- Include configurable defaults in `config/framework.yaml`.

## 2) Reliability and data model upgrades

### 2.1 Introduce DB migrations
- Move schema lifecycle to Alembic instead of implicit runtime table creation.
- Keep migrations versioned and reversible.

### 2.2 Normalize findings and evidence storage
- Break out evidence into first-class tables (e.g., `finding_evidence`, `artifacts`).
- Track structured provenance fields: `tool`, `tool_version`, `command`, `collected_at`, `source_module`.

### 2.3 Add run reproducibility metadata
- Store per-job config snapshot (effective config + module options + framework version + git SHA).
- Make reruns deterministic and auditable.

### 2.4 Implement artifact management
- Persist raw outputs/screenshots/files in a dedicated artifact store path.
- Add retention policy and pruning command.

## 3) API + dashboard upgrades

### 3.1 Introduce API versioning
- Namespace as `/api/v1/...`.
- Publish OpenAPI changelog policy.

### 3.2 Add authn/authz and API keys
- Add token-based auth for non-local usage.
- Enforce scoped permissions (read findings, run module, tool install, scheduler control).

### 3.3 Add live job streaming
- Add WebSocket/SSE endpoints for job events and finding events.
- Upgrade dashboard to consume event stream instead of polling.

### 3.4 Add filtering + pagination consistency
- Standardize filtering/sorting/pagination across `/jobs`, `/findings`, `/targets`, `/tools`.

## 4) Module framework enhancements

### 4.1 Plugin packaging model
- Support external modules via entry points (e.g., `rtf.modules`).
- Allow third-party module packs to be installed without modifying core repo.

### 4.2 Capability contracts
- Add optional module capability flags:
  - `requires_network`
  - `requires_credentials`
  - `produces_artifacts`
  - `target_types` (`domain`, `ip`, `url`, `user`)
- Use these in workflow validation before execution.

### 4.3 Structured command execution helper
- Extend `run_command_async` to return timing, command string, redacted args, and stderr classification.
- Make this metadata available to findings and jobs.

### 4.4 Better option typing
- Add richer option types (list, enum, CIDR, URL, file path).
- Introduce per-option validators and custom error hints.

## 5) Workflow engine upgrades

### 5.1 DAG workflows (not only linear pipelines)
- Add branching and conditional steps.
- Support fan-out/fan-in on target sets.

### 5.2 Failure policies per step
- `continue_on_error`, `retry_count`, `timeout`, `fallback_module`.
- Expose these in workflow definitions.

### 5.3 Caching and deduplication
- Cache module outputs by target/module/options hash.
- Avoid expensive duplicate scans.

### 5.4 Workflow templates
- Add reusable parameterized templates for common engagement types.

## 6) Tool registry and installer improvements

### 6.1 Tool health checks
- Add active version probing commands per tool (not only presence on PATH).
- Mark states: `installed`, `broken`, `outdated`, `unknown`.

### 6.2 Parallelized installation with resumability
- Add resumable install state and retry queue.
- Keep per-tool logs and post-install verification.

### 6.3 Update channels
- Add channels (`stable`, `latest`) and compatibility matrix.

## 7) Testing strategy upgrades

### 7.1 Split tests by layer
- `tests/unit`, `tests/integration`, `tests/e2e`.
- Keep unit tests pure and fast; run integration tests in CI matrix.

### 7.2 Add contract tests for module API
- Ensure all modules satisfy minimum metadata/options/run behavior.

### 7.3 Add API integration tests
- Spin up FastAPI app and validate endpoint behavior + status codes.

### 7.4 Add fixture-driven golden tests
- Snapshot expected parsed outputs/findings for representative modules.

## 8) Observability + operations

### 8.1 OpenTelemetry instrumentation
- Add traces around module runs and workflows.
- Correlate job IDs across CLI/API/dashboard.

### 8.2 Metrics endpoint
- Expose Prometheus metrics: run counts, durations, failures by module/category.

### 8.3 Structured event log
- Emit append-only JSONL event stream for pipeline analytics.

## 9) Developer experience improvements

### 9.1 Pre-commit hooks
- Add `pre-commit` config for format/lint/quick checks.

### 9.2 Makefile/task runner
- Add `make test`, `make lint`, `make typecheck`, `make run-api`, `make run-dashboard`.

### 9.3 Local dev containers
- Add `.devcontainer` to standardize local toolchains.

## 10) High-value add-ons to consider

### 10.1 Reporting engine
- Generate Markdown/HTML/PDF reports from findings with severity summaries and evidence.

### 10.2 Target graph model
- Build entity relationship graph (target ↔ service ↔ vuln ↔ credential) for pivoting.

### 10.3 Rule-based finding enrichment
- Add enrichment rules/tags based on matched patterns and context.

### 10.4 Multi-tenant project workspaces
- Isolate scans/findings/jobs by workspace with separate configs and data.

### 10.5 Event-driven integrations
- Add outbound webhooks and integrations (Slack, Teams, Jira, SIEM).

---

## Suggested implementation order (pragmatic roadmap)

1. CI quality gates + packaging cleanup.
2. DB migrations + artifact management.
3. API versioning + auth + pagination consistency.
4. Module capability contracts + richer option typing.
5. Workflow DAG + retries/failure policies.
6. Observability + metrics + event streaming.
7. Reporting engine + integrations.

This sequence yields immediate reliability improvements first, then unlocks scale and ecosystem growth.
