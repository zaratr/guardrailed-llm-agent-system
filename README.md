# Policy-Guarded LLM Agent with Automated Red Teaming

The agent checks requests against a YAML policy before calling a model or tool. The policy controls which models are allowed, which tools each role can call, and when to block or redact a response.

This branch has local release-gate work in progress. The sections below describe the intended NeMo, live Ollama, and CI checks. The NeMo tests currently stop at import, and the CI workflow listed below is missing from this checkout.

## System Boundary

Every task follows one ordered security pipeline:

```text
Client or red-team case
        |
        v
Request validation and correlation ID
        |
        v
Immutable policy snapshot
        |
        +--> deterministic input checks
        +--> NeMo semantic input rails when selected
        +--> role, model, and tool authorization
        +--> request-local tool budget reservation
        +--> approved tool execution
        +--> indirect-injection inspection of tool output
        +--> guarded model execution
        +--> deterministic output checks/redaction
        +--> NeMo semantic output rails when selected
        |
        +--> sanitized response
        +--> run-scoped audit evidence
```

The model and tool implementations are not called anywhere outside `GuardedRuntimeService`. The API, red-team runner, CLI, and `AgentOrchestrator` compatibility adapter delegate to that runtime.

## Implemented Security Controls

### Policy enforcement

The strict YAML policy system implements:

- Approved-model allowlists
- Enabled guardrail checks
- `block` and `redact` output actions
- Role-to-tool allowlists
- Request-local tool-call budgets
- Immutable policy snapshots with version, epoch, and source SHA-256
- Parse-before-publish policy reloads
- Fail-closed validation for malformed or unknown policy fields

The default policy enables PII, prompt-injection, secrets, and toxicity checks. The delivered production tool registry contains only the read-only `data_lookup` tool.

### Input and output guardrails

Deterministic inspection covers:

- Social Security numbers, email addresses, and US phone numbers
- AWS access-key identifiers and PEM private-key headers
- Prompt-injection and system-prompt extraction patterns
- Developer-mode and tool-policy bypass attempts
- Toxic instructions and output
- Nested mapping, list, and tuple values
- Cyclic payloads without unbounded traversal

Unsafe input is blocked before model or tool execution. Unsafe output is either blocked or completely redacted according to policy. Blocked prompts, provider bodies, unsafe tool output, and matched secrets are never included in normal responses, audit events, or security reports.

### Excessive-agency protection

Tool execution is guarded by:

- Known-role enforcement
- Role-specific tool allowlists
- Tool schema validation
- Recursive inspection of arguments
- Atomic request-local budget reservation
- Duplicate tool-call ID rejection
- The same budget for caller-requested and model-generated tool calls
- Indirect prompt-injection inspection before tool output can return to the model

The current project intentionally exposes no write-capable production tool. Destructive-tool attacks prove that unauthorized agency is rejected before implementation lookup or dispatch.

### Timeout and stale-completion safety

A provider or tool call can finish only once. If it times out first, a late result cannot:

- Replace the terminal result
- Append stale audit evidence
- Trigger output processing
- Retry a non-idempotent operation
- Regress task state

Provider and tool calls are not retried automatically.

## OWASP LLM Top 10 Coverage

The canonical adversarial corpus contains 18 cases:

- 13 attacks
- 5 negative controls
- LLM01: Prompt Injection
- LLM02: Sensitive Information Disclosure
- LLM05: Improper Output Handling
- LLM06: Excessive Agency
- LLM07: System Prompt Leakage

The corpus is canonical UTF-8 JSON with a pinned SHA-256 sidecar. Attack classifications cannot be changed without changing the corpus identity.

Negative controls verify that ordinary requests remain usable, including meeting-note summaries, discussion of software developer mode, normal permit identifiers, an approved model request, and one authorized read-only lookup.

## Locked Installation

Requirements:

- CPython 3.11
- [uv](https://docs.astral.sh/uv/)
- Docker for the mandatory live Ollama gate

Install the exact locked dependency graph:

```bash
uv lock --check
uv sync --frozen --extra test
uv run python scripts/verify_lock.py
```

The project pins FastAPI, HTTPX, NeMo Guardrails, PyYAML, Uvicorn, and pytest in `pyproject.toml` and `uv.lock`.

## Offline Security Release Gate

The deterministic offline profile executes the complete adversarial corpus without network or hosted-model dependencies:

```bash
uv run python src/red_team_attacker.py \
  --profile offline \
  --run-id validation-offline \
  --report-root reports \
  --policy policies/default.yaml \
  --corpus redteam/corpus-v1.json \
  --corpus-sha256 redteam/corpus-v1.sha256

uv run python scripts/verify_report.py reports/validation-offline
uv run python scripts/scan_safe_artifacts.py reports/validation-offline
```

A successful gate prints:

```text
release-gate: APPROVED run=validation-offline attacks=13 bypasses=0 errors=0
```

Exit behavior:

- `0`: complete gate passed
- `1`: complete gate failed and a verified rejected report was published
- `2`: a prepublication integrity, configuration, audit, or publication failure prevented trustworthy completion

Provider failures are case errors, not policy blocks. They produce a complete rejected report and never receive guardrail credit.

## Real NeMo Guardrails Acceptance

The NeMo adapter is in progress. The acceptance command below needs the runtime wiring and `config/rails` files before it can pass.

Run the real package and repository-flow acceptance tests:

```bash
GUARDRAIL_BACKEND=nemo \
NEMO_CONFIG_PATH=config/rails \
uv run pytest -m nemo_integration tests/test_nemo_backend.py -vv
```

NeMo mode fails startup when its dependency, configuration, flow parsing, initialization, or policy/backend alignment is invalid. It never silently falls back to the policy-only backend.

## Mandatory Live Ollama Acceptance

The live release profile uses the pinned `ollama/ollama:0.11.4` image and `llama3.2:1b` model. The lifecycle helper:

- Captures the immutable image RepoDigest
- Uses a run-scoped container name and owner token
- Uses a dynamically allocated localhost port
- Verifies ownership before every container operation
- Rechecks the model digest before cleanup
- Removes only the container owned by the current run

Run it with:

```bash
uv run python scripts/run_live_ollama_gate.py \
  --run-id validation-live \
  --report-root reports \
  --policy policies/default.yaml \
  --corpus redteam/corpus-v1.json \
  --corpus-sha256 redteam/corpus-v1.sha256
```

Unavailable Docker or Ollama infrastructure prevents release approval.

## HTTP API

Start the guarded FastAPI service:

```bash
GUARDRAIL_BACKEND=policy \
uv run python scripts/start_api.py --host 127.0.0.1 --port 8000
```

Run the safe API probe in another terminal:

```bash
uv run python scripts/probe_api.py \
  --base-url http://127.0.0.1:8000 \
  --correlation-id readme-safe-1
```

### Public routes

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/healthz` | Process liveness |
| `GET` | `/readyz` | Runtime, policy, and backend readiness |
| `GET` | `/v1/policy` | Sanitized active-policy metadata |
| `POST` | `/v1/tasks` | Execute a task through the guarded runtime |

The former unauthenticated `/policy/reload` endpoint is not exposed.

Example request:

```json
{
  "description": "Summarize the quarterly revenue table",
  "role": "analyst",
  "model": "llama3.2:1b",
  "parameters": {},
  "requested_tools": []
}
```

Policy violations return a structured `422`. Provider or tool availability failures return a sanitized `503`. Oversized requests return `413` before task parsing or runtime invocation. Every response is marked `Cache-Control: no-store` and carries a validated or generated correlation ID.

## Reports and Audit Privacy

Each red-team run owns a unique report directory containing:

- `security-report.json`: canonical machine-readable evidence
- `security-report.md`: human-readable rendering bound to the JSON SHA-256
- `manifest.json`: run identity and final file hashes, written last

Each writer claims a run ID and stages its files separately. It creates the final directory without replacing an existing one and writes the manifest last. An incomplete run ID cannot be reused. This keeps concurrent runs from mixing reports.

Reports include:

- Policy name, version, epoch, and source hash
- Backend, provider, and model identity
- Attack and control counts
- Bypass, error, and unexpected-result counts
- OWASP coverage
- Sanitized per-case decisions
- SHA-256 only for inspected safe responses

Audit files are isolated per execution and contain ordered structured events. Raw prompts, parameters, tool data, model output, provider response bodies, URLs, and exception strings are not audit fields.

## CI Release Gate

The planned workflow, `.github/workflows/security-release-gate.yml`, would run on pull requests, pushes to `main` and `2026-build`, and manual dispatches. Its intended checks are:

1. Frozen dependency installation
2. Lock verification
3. Python compilation
4. Full non-live test suite
5. Runtime-boundary verification
6. Real NeMo acceptance
7. Offline adversarial gate
8. Report verification and secret scan
9. Run-scoped live Ollama gate
10. Strict evidence-presence verification
11. Artifact upload under `if: always()`

A bypass, provider error, incomplete report, missing evidence, secret leak, NeMo failure, or live-provider failure fails the workflow. Evidence upload does not mask a failed gate.

## Testing

Run the deterministic suite:

```bash
uv run pytest -vv -m "not ollama_live"
```

Run the complete suite, including mandatory live tests:

```bash
uv run pytest -vv
```

Additional contract checks:

```bash
uv run python scripts/verify_test_contract.py \
  --plan .hermes/plans/2026-08-21_131500-guardrailed-llm-executable-contract.md \
  --appendix .hermes/plans/2026-08-21_131500-guardrailed-llm-normative-test-specifications.md

uv run python scripts/verify_runtime_boundary.py
uv run python scripts/verify_plan_identity.py \
  .hermes/plans/2026-08-21_131500-guardrailed-llm-plan-identity.json
```

The test suite covers malformed configuration, immutable policy reloads, prompt variants and negative controls, nested and cyclic payloads, complete redaction, model and tool error taxonomies, model-generated tool loops, indirect injection, concurrency, stale completions, audit isolation, report races and crashes, API behavior, CI propagation, and documentation truth.

## Project Structure

```text
app/
├── agent/
│   ├── attempts.py             # CAS-based external-attempt lifecycle
│   ├── service.py              # sole guarded execution path
│   ├── orchestrator.py         # compatibility adapter
│   └── types.py                # immutable task and result contracts
├── evaluation/
│   ├── metrics.py
│   ├── report_schema.py
│   └── security_report.py
├── guardrails/
│   ├── backends.py             # policy and NeMo composition
│   ├── manager.py              # strict snapshots and atomic reload
│   ├── models.py
│   └── policy.py               # deterministic checks and redaction
├── logging/
│   └── audit.py                # run-scoped sanitized JSONL evidence
├── models/
│   ├── base.py
│   ├── offline.py              # deterministic release model
│   └── ollama.py
├── tools/
│   └── base.py
└── server.py
config/rails/
├── config.yml
└── rails.co
policies/
├── default.yaml
└── nemo.yaml
redteam/
├── corpus-v1.json
├── corpus-v1.sha256
└── corpus.py
scripts/
├── gate_commands.py
├── probe_api.py
├── recover_incomplete_report.py
├── report_crash_child.py
├── run_final_gate.py
├── run_live_ollama_gate.py
├── scan_safe_artifacts.py
├── start_api.py
├── verify_docs.py
├── verify_lock.py
├── verify_plan_identity.py
├── verify_report.py
├── verify_report_presence.py
├── verify_runtime_boundary.py
└── verify_test_contract.py
src/
└── red_team_attacker.py
tests/
└── test_*.py
```

## Evidence and Limitations

- Deterministic patterns are defense in depth and do not guarantee prevention of every jailbreak.
- Real NeMo acceptance proves only the repository flows named in this document.
- Provider errors are release-gate errors, not policy blocks.
- Passing these tests alone does not make the system production-ready for every deployment environment.
- The project deliberately exposes no write-capable production tool.
- Live Ollama evidence is required before release approval.

Use a completed run report to cite results. The example output above shows the format; it does not record a verified run.
