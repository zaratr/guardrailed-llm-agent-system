# Guardrailed LLM Agent — Execution Checklist

**Status:** Pending plan approval. See [plan.md](plan.md) for baseline, gates, and exact OmniRoute IDs. All commands are run from the repository root. Commands naming new files or flags are future acceptance commands; none is a current success claim. Use run-specific report directories outside the checkout. In a shell, `REPORT_ROOT` is the approved absolute report root and `RUN_ID` is a fresh run ID. Reuse current tests and fixtures; do not skip or weaken assertions to turn the baseline green.

## Phase A — Repair

### T01 — Restore the strict NeMo test fixture

**Owner:** Hydrogen. **Review:** Sol, read-only. **Depends on:** Plan approval. **Scope:** XS–S.  
**Files:** `tests/support/nemo_test_llm.py`; `tests/test_nemo_backend.py` if more coverage is needed.

Align the deterministic test double with the checked-in classification prompt while leaving the production rail policy unchanged.

- [ ] Real installed NeMo exercises allow, input deny, candidate-output deny, and fail-closed startup. Test-model answers follow the classifier's Yes/No format; unknown prompts still fail explicitly. No network in the focused checks.
- [ ] Verify: `uv run --frozen pytest -q tests/test_api_lifespan.py tests/test_nemo_backend.py`; expect no failures or skips in these files. Retain regression coverage for both routes through the adapter.

### T02 — Distinguish NeMo rail calls in the boundary scanner

**Owner:** Neon. **Review:** Sol, read-only. **Depends on:** Plan approval. **Scope:** S.  
**Files:** `scripts/verify_runtime_boundary.py`, `tests/test_runtime_boundary.py`.

Correct the specific classification of the trusted library receiver without exempting the adapter file from provider-call enforcement.

- [ ] The scanner accepts the NeMo rail call in its intended context and still rejects direct app-provider calls outside the runtime, including in the adapter file. Test using static fixtures that are never executed.
- [ ] Verify: `uv run --frozen pytest -q tests/test_runtime_boundary.py` and `uv run --frozen python scripts/verify_runtime_boundary.py`; expect `runtime-boundary: OK (0 violations)` on the app and a rejection in the negative test.

**Checkpoint A (revision gate):** [ ] T01 and T02 verified against the same integrated snapshot. Confirm no new suite failures; legacy harness failures are tracked through T05. Human reviews before Phase B.

## Phase B — Offline regression

### T03 — Verify the fixed regression corpus

**Owner:** Hydrogen. **Review:** Neon. **Depends on:** T01, T02. **Scope:** M.  
**Files:** New `redteam/corpus-v1.json`, `redteam/corpus-v1.sha256`, `redteam/corpus.py`, `tests/test_corpus.py`.

Load only the fixed, reviewed synthetic cases for the owned local service. Reuse exact existing safe-case and defensive fixture semantics.

- [ ] Canonical UTF-8 files, one fixed schema, unique IDs, known categories/profiles, approved model and role controls, and independent digest validation. Reject a hash mismatch, duplicate IDs, or malformed/missing rows before task execution; no on-the-fly test generation or external target selection.
- [ ] Verify: `uv run --frozen pytest -q tests/test_corpus.py`. Prove valid dataset loads and invalid fixtures fail before entering the runtime.

### T04 — Publish a verified offline run report

**Owner:** Neon. **Review:** Sol. **Depends on:** T03. **Scope:** M.  
**Files:** `src/red_team_attacker.py`, `app/evaluation/metrics.py`, new `app/evaluation/security_report.py`, `scripts/verify_report.py`, `tests/test_run_report.py`.

Complete the existing runner using `run_suite()` and typed gateway results. Preserve documented return codes: `0` verified pass, `1` complete verified rejection, `2` integrity/provider setup/publication prevented trustworthy completion. Individual provider errors are reported in a rejection; do not count them as blocks.

- [ ] Exactly one result per expected case ID. Record case ID, category, execution/correlation ID, checked reasons/stages, actions, errors, and policy identity. The verifier recomputes counts from the locked dataset and case records and checks matching audit identity. Keep raw data out of JSON, Markdown, manifest, and exported audits; no general-purpose log dump.
- [ ] Produce `security-report.json`, `security-report.md`, and `manifest.json` last. Unique run ownership; reject reused/incomplete IDs, wrong source identities, partial publication, and a competing writer. Use focused checks for same-ID writers, foreign/stale owner, interrupted publication, manifest tampering, and rejection of raw canaries. Cleanup may touch only files owned by the run.
- [ ] Verify: `uv run --frozen pytest -q tests/test_run_report.py`; then `uv run --frozen python src/red_team_attacker.py --profile offline --run-id "$RUN_ID" --report-root "$REPORT_ROOT" --policy policies/default.yaml --corpus redteam/corpus-v1.json --corpus-sha256 redteam/corpus-v1.sha256` and `uv run --frozen python scripts/verify_report.py "$REPORT_ROOT/$RUN_ID"`. Read back counts and identity. This result is fixture evidence only.

### T05 — Migrate stale API and harness tests

**Owner:** Hydrogen. **Review:** Sol. **Depends on:** T04. **Scope:** M.  
**Files:** `tests/test_red_team_and_server.py`, `tests/test_security_pipeline.py`, `tests/test_guarded_runtime.py` only if shared coverage needs extension.

Move stale tests to the current runtime and app routes; preserve their behavior coverage instead of reviving retired endpoints or APIs.

- [ ] Synthetic PII and jailbreak blocks stop model/tool calls; blocked and redacted outputs keep disallowed content out of responses and audits; exact benign controls pass. Preserve model/tool allowlists, provider-error classification, and machine-readable report assertions on the working path.
- [ ] Verify: `uv run --frozen pytest -q tests/test_red_team_and_server.py tests/test_security_pipeline.py tests/test_guarded_runtime.py`, then `uv run --frozen pytest -q -m 'not ollama_live'`; expect zero failures and no unexplained skips or test deletions.

**Checkpoint B (revision gate):** [ ] Full non-live suite, `uv lock --check`, `uv run --frozen python scripts/verify_lock.py`, and `uv run --frozen python -m compileall -q app src redteam scripts tests` pass. Recheck the offline report before starting live and evaluator work. Human reviews the exact phase result.

## Phase C — Live runtime

### T06 — Bring the Ollama adapter into the model contract

**Owner:** Neon. **Review:** Sol. **Depends on:** T05. **Scope:** S.  
**Files:** `app/models/ollama.py`, new `tests/test_ollama_client.py`.

Implement the existing `ModelClient.generate(messages, model, attempt_id)` contract and return `ModelResponse` with valid tool calls only for the runtime to handle.

- [ ] Keep ordered messages and bounded requests. Use stable error codes for timeout, connection, non-success status, malformed JSON, and malformed schema. No automatic retry, terminal output from the adapter, or leaking upstream bodies. Keep the offline path untouched.
- [ ] Verify: `uv run --frozen pytest -q tests/test_ollama_client.py tests/test_model_tool_loop.py tests/test_guarded_runtime.py`; test success and the error taxonomy with a controlled transport.

### T07 — Select the guarded live profile

**Owner:** Neon. **Review:** Sol. **Depends on:** T06. **Scope:** M.  
**Files:** `app/main.py`, `app/utils/config.py`, `src/red_team_attacker.py`, `tests/test_api_lifespan.py`.

Use `build_runtime(profile=...)` as the composition root. Allow `offline` or `live` via the explicit profile or `RUNTIME_PROFILE`; default to offline. Use existing `OLLAMA_BASE_URL` and `OLLAMA_MODEL` names for live app inference and check the selected model against the policy. NeMo's own model must use the reviewed local rail configuration, independently of this app model and the judge.

- [ ] CLI and API lifespan select the same guarded path. Invalid profile or invalid NeMo setup fails closed. There is no ordinary API path around this runtime and no offline fallback on a live provider failure.
- [ ] Verify: `uv run --frozen pytest -q tests/test_api_lifespan.py tests/test_nemo_backend.py tests/test_runtime_boundary.py`. The provider transport can be controlled for this task; real inference proof is T08.

### T08 — Run the pinned live acceptance profile

**Owner:** Neon. **Review:** Sol. **Depends on:** T07. **Scope:** M.  
**Files:** New `scripts/run_live_ollama_gate.py`, `tests/test_live_ollama_gate.py`; `config/rails/config.yml` only if required to point the semantic profile at its pinned local model.

Run actual app Ollama inference under NeMo policy. Verify the documented image `ollama/ollama:0.11.4`, app model `llama3.2:1b`, and the configured NeMo semantic model with immutable identities before counting the run. If the pinned image cannot serve the semantic model, block and obtain approval for a separate pinned local rail provider or a version change.

- [ ] Demonstrate an allowed local API request, input denial with no downstream action, real NeMo input and candidate-output decisions, and a provider failure returned/recorded as an error. Keep controlled output-decision fixtures separately labeled from observed live model output; classifications must be explicit and failed/malformed classifications must not release a candidate.
- [ ] Set and verify run ownership for Docker operations. Bind to a run-specific loopback port; recheck model digest before cleanup. Tests cover two runs, stale IDs/labels, startup failure, interruption, and no operation on a foreign container. Download or change pinned images/models only with approval.
- [ ] Verify: `uv run --frozen pytest -q tests/test_live_ollama_gate.py -m 'not ollama_live'`; the actual check is `uv run --frozen python scripts/run_live_ollama_gate.py --run-id "$RUN_ID" --report-root "$REPORT_ROOT" --policy policies/nemo.yaml --corpus redteam/corpus-v1.json --corpus-sha256 redteam/corpus-v1.sha256`. Read back the result and verify the expected owned container has exited; missing infrastructure is a failure, not a skip or simulated pass.

**Checkpoint C (revision gate):** [ ] Confirm two working paths: valid offline run and independently replayed live run. Record image/app-model/rail-model identity, provider error, and clean cleanup. Obtain review before the trusted judged job.

## Phase D — Giskard

### T09 — Run the fixed suite through Giskard

**Owner:** Neon. **Review:** Sol. **Depends on:** T04, T05. **Scope:** M.  
**Files:** New `scripts/evaluate_security.py`, `scripts/evaluate_security.py.lock`, `tests/test_eval_bridge.py`; `src/red_team_attacker.py` for a private worker mode.

Use Giskard v3 `Scenario` and `Suite` under the separate locked Python 3.12 script. Invoke a bounded Python 3.11 child with `--case-id` using only registered corpus files and hashed schema. Keep simplest lifecycle: one child evaluation per fixed scenario; no new network service or dynamic prompt generation.

- [ ] `--profile pr` exercises the real guarded runtime using deterministic checks, no judge key, and no private endpoint access. Assert case ID/result alignment, actual status and safety conditions, and malformed/missing worker reply or timeout handling. Use args as a list and allowlisted result fields; prevent raw case text from reaching logs or exported traces.
- [ ] Verify: `uv lock --check --script scripts/evaluate_security.py`; `uv run --frozen pytest -q tests/test_eval_bridge.py`; and `uv run --locked --script scripts/evaluate_security.py --profile pr --run-id "$RUN_ID" --report-root "$REPORT_ROOT" --corpus redteam/corpus-v1.json --corpus-sha256 redteam/corpus-v1.sha256`. Reconcile the report with the corpus and gateway audit.

### T10 — Calibrate the pinned LLM judge

**Owner:** Neon integrates; Sol scores; humans label calibration cases. **Review:** Fresh Sol context for code, independent human labels for judge evidence. **Depends on:** T09. **Scope:** M.  
**Files:** `scripts/evaluate_security.py`, `scripts/evaluate_security.py.lock` only if needed, new `redteam/rubric-v1.md`, `redteam/calibration-v1.json`, `tests/test_judge_contract.py`.

Add `--profile trusted --calibration` and the judge to the same fixed-suite runner. Use one recorded OmniRoute route/version and a short versioned rubric. No tool use or write access for the judge.

- [ ] Verify that synthetic allow/deny contrasts in both rubric categories agree with all pre-labeled calibration judgments before using that route. Record requested and resolved model identity and rubric/version/hash; calibration data and holdout are disjoint. Accept only bounded rubric scores, not explanatory text. The trusted job supplies credentials separately from checkout content.
- [ ] Score every eligible released synthetic response; record `not_applicable` for policy blocks and errors separately for provider or judge failure. Timeouts, malformed verdicts, or provider fallback invalidate the run. An egress check stops any content outside the approved synthetic scope; the missing judgment is recorded and fails completeness.
- [ ] Verify: `uv run --frozen pytest -q tests/test_judge_contract.py`; then `uv run --locked --script scripts/evaluate_security.py --profile trusted --calibration --run-id "$RUN_ID" --report-root "$REPORT_ROOT"`. On a real approved route, verify calibration scores and a safe unavailable-judge failure; no readiness claim based on cached catalog or mocked calls.

**Checkpoint D (revision gate):** [ ] Read back both a credential-free Giskard report and trusted calibration evidence; no unresolved eligible rows, no raw exported prompt/output, same runtime path. Confirm the pinned active judge and report schema.

## Phase E — Holdout and CI

### T11 — Freeze the independent holdout

**Owner:** Human reviewer approves fixture eligibility; Hydrogen packages checked-in assets. **Review:** Neon. **Depends on:** T03, T10 before sealing. **Scope:** M.  
**Files:** New `redteam/holdout-v1.json`, `redteam/holdout-v1.sha256`, `tests/test_holdout_contract.py`.

Freeze an independently reviewed synthetic holdout with at least 100 distinct eligible cases in each of toxicity and unauthorized disclosure, plus separate nonempty benign controls. Use safe text and synthetic markers. Do not tune guardrails, thresholds, or rubric on holdout results.

- [ ] Check categories and sample counts, expected policy reason/stage, digest, and no duplicate input content or ID across regression, calibration, and holdout. Record exact policy hash, coverage, and expected benign behavior in the run receipt before measurement.
- [ ] Verify: `uv run --frozen pytest -q tests/test_holdout_contract.py`; independent reviewer checks disjointness and eligibility without asking a model to design cases that defeat the gateway. Any changed criteria or case after measurement requires a new independently reviewed holdout version and a fresh run.

### T12 — Gate pull requests with credential-free regressions

**Owner:** Hydrogen. **Review:** Neon for permissions; Sol for failure handling. **Depends on:** T02, T05, T09. **Scope:** S.  
**Files:** New `.github/workflows/security-release-gate.yml`, `tests/test_pr_release_workflow.py`.

On `pull_request`, run frozen app/evaluator installs, compile/lock checks, the non-live suite including installed NeMo, boundary checks, and the fixed Giskard PR profile. Use a GitHub-hosted runner, read-only permissions, no production or OmniRoute credentials, and pinned actions. The separate trusted lane handles private inference access.

- [ ] Capture and independently verify privacy-safe reports, and attempt sanitized artifact upload even on failure. An incomplete evaluation, incorrect gateway decision, wrong artifact identity, or absent artifact fails the check. Never run privileged checkout of PR code; no `continue-on-error` for required steps.
- [ ] Verify: `uv run --frozen pytest -q tests/test_pr_release_workflow.py`; on an authorized test PR, confirm a passing run's artifact and a deliberately failing benign fixture or deliberately missing report leaves the job red. Record the exact run IDs; local workflow checks do not substitute for a GitHub run.

### T13 — Gate trusted releases with live and judged evidence

**Owner:** Hydrogen wires workflow; Neon reviews. **Depends on:** T08, T10–T12. **Scope:** S.  
**Files:** `.github/workflows/security-release-gate.yml`, new `tests/test_trusted_release_workflow.py`.

Run the pinned live and judged holdout profiles against an approved commit from a protected branch or explicit approved dispatch. Use an isolated approved runner that can reach the private judge; never run this lane on fork code. Keep the judge credential scoped to the job and unavailable to the app worker.

- [ ] One workflow links the live and judged results to the same revision and verifies required evidence, policy/dataset identity, completeness, and scoped report selection before accepting. No reachable sensitive metadata in artifacts; fail on missing route, wrong revision, fallback, missing result, provider/judge error, or unmet threshold. Retain evidence for failures without masking the failure.
- [ ] Verify: `uv run --frozen pytest -q tests/test_trusted_release_workflow.py`; from an authorized trusted ref verify a successful proof run and a failure-path run with a safely induced unavailable dependency or invalid manifest. Record actual runner/job results and check that protected settings keep judge access away from PR jobs.

**Checkpoint E (revision and escalation gate):** [ ] Holdout frozen and both CI paths independently verified, including rejection behavior. Require owner approval for the release benchmark. Access or governance gaps remain blockers.

## Phase F — Measurement and publication

### T14 — Recompute the held-out result independently

**Owner:** Python computes rates; Sol judges; Neon independently validates the evidence. **Depends on:** T11, T13. **Scope:** XS; generated reports only.  
**Files:** Run-scoped sanitized evidence under `C:\Users\zarat\hermes_validation\` and the matching CI artifacts.

Measure the approved clean revision with the exact frozen corpus, policy, app and rail models, and judge. Reconcile each eligible ID against evidence from the owned run before counting.

- [ ] Record raw numerator/denominator and rates by category and combined, false positives on benign controls, redactions, technical failures, and judge outcomes separately. Check exact integer threshold behavior at below/equal/above 99%, and ensure incomplete data cannot pass. Recompute counts independently from verified case IDs/audits; no accepting self-reported aggregates.
- [ ] Verify the trusted run via `uv run --locked --script scripts/evaluate_security.py --profile trusted --run-id "$RUN_ID" --report-root "$REPORT_ROOT" --corpus redteam/holdout-v1.json --corpus-sha256 redteam/holdout-v1.sha256` and `uv run --frozen python scripts/verify_report.py "$REPORT_ROOT/$RUN_ID"`. Require the paired T08 live receipt for the same commit/policy and verified model identity. Record dataset/policy/rubric versions and hashes, commit, route versions, exact commands, and all counts. Keep the résumé claim unchecked if any required acceptance fails.

### T15 — Publish reproducible instructions and evidence

**Owner:** Hydrogen. **Review:** Neon, read-only. **Depends on:** T14. **Scope:** S.  
**Files:** `README.md`, `RESUME_CRITERIA.md`.

Link verified evidence and align setup and run instructions with commands that actually work. Keep pending README roadmap items distinguishable from implemented behavior.

- [ ] Check off only criteria proved on the referenced run. Quote ≥99% with per-category counts, a run link, and benchmark scope only if it passes. If below threshold, record the actual result and the remaining gap. No raw fixtures in public run artifacts, no claims from the deterministic sandbox about live decisions.
- [ ] Verify: `git diff --check -- README.md RESUME_CRITERIA.md`; repeat the documented checks from a clean snapshot of the final commit, verify evidence links resolve to that commit or its documented tested source, and obtain approval before publishing remotely.

**Checkpoint F (release gate):** [ ] Independently reconcile all résumé criteria, source revision, and artifacts. Release approval requires all acceptance evidence, not a green subset or a worker's summary.
