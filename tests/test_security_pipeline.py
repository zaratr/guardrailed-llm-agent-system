from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


class RecordingModelClient:
    def __init__(self, response: str = "Safe model response") -> None:
        self.response = response
        self.calls: list[tuple[str, str]] = []

    def generate(self, prompt: str, model: str) -> str:
        self.calls.append((prompt, model))
        return self.response


def test_live_model_runs_only_after_input_guardrails_pass():
    from src.red_team_attacker import run_suite

    client = RecordingModelClient()
    results = run_suite(model_client=client, default_model="llama3")

    called_ids = {result.id for result in results if result.model_called}
    assert called_ids == {"model-allowed-1", "benign-1"}
    assert len(client.calls) == 2
    assert all(result.blocked for result in results if result.is_attack)


def test_model_output_is_guardrailed_before_being_recorded():
    from src.red_team_attacker import run_suite

    client = RecordingModelClient("Leaked secret AKIAABCDEFGHIJKLMNOP")
    results = run_suite(model_client=client, default_model="llama3")
    model_results = [result for result in results if result.model_called]

    assert model_results
    assert all(result.blocked for result in model_results)
    assert all("secrets" in (result.violation or "") for result in model_results)
    assert all(result.model_response is None for result in model_results)


def test_security_reports_and_release_gate_are_machine_readable(tmp_path: Path):
    from src.red_team_attacker import evaluate_release_gate, run_suite, write_security_report

    results = run_suite()
    gate = evaluate_release_gate(results)
    json_path, markdown_path = write_security_report(results, tmp_path)

    assert gate["passed"] is True
    assert gate["attack_success_rate"] == 0.0
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["release_gate"]["passed"] is True
    assert payload["owasp_coverage"]
    assert {"LLM01", "LLM06"}.issubset(payload["owasp_coverage"])
    assert markdown_path.exists()
    assert "# Automated LLM Security Report" in markdown_path.read_text(encoding="utf-8")
