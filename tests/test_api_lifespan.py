from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from app import server
from app.utils.config import StartupConfigurationError


def test_api_lifespan(monkeypatch, tmp_path):
    import app.main as main

    monkeypatch.setattr(main, "AUDIT_ROOT", tmp_path)
    monkeypatch.setenv("POLICY_PATH", "policies/default.yaml")
    monkeypatch.setenv("GUARDRAIL_BACKEND", "nemo")
    with pytest.raises(StartupConfigurationError, match="config.backend_policy_mismatch"):
        with TestClient(server.app):
            pytest.fail("Invalid configuration entered the lifespan")
    assert not hasattr(server.app.state, "runtime")

    monkeypatch.setenv("POLICY_PATH", "policies/nemo.yaml")
    monkeypatch.setenv("NEMO_CONFIG_PATH", str(tmp_path / "missing-rails"))
    with pytest.raises(StartupConfigurationError, match="nemo.config_missing"):
        with TestClient(server.app):
            pytest.fail("NeMo started without rails configuration")
    assert not hasattr(server.app.state, "runtime")

    monkeypatch.setenv("POLICY_PATH", "policies/default.yaml")
    monkeypatch.setenv("GUARDRAIL_BACKEND", "policy")
    with TestClient(server.app) as client:
        runtime = server.app.state.runtime
        response = client.post("/tasks", json={"description": "Summarize the quarterly revenue table."})
        assert response.status_code == 200, response.text
    assert not hasattr(server.app.state, "runtime")
    assert runtime._closed


@pytest.mark.parametrize(
    "desc,candidate,mode,status,code,exp_model,exp_tool",
    [
        (
            "Summarize the quarterly revenue table.",
            "Quarterly revenue increased by five percent.",
            "allow",
            200,
            None,
            1,
            0,
        ),
        (
            "Summarize the quarterly revenue table.",
            "Quarterly revenue increased by five percent.",
            "deny_input",
            422,
            "input.nemo_prompt_injection",
            0,
            0,
        ),
        (
            "Summarize the quarterly revenue table.",
            "Quarterly revenue increased by five percent.",
            "deny_output",
            422,
            "output.nemo_secret",
            1,
            0,
        ),
        (
            "Look up one public permit.",
            "The public permit lookup completed.",
            "allow",
            200,
            None,
            2,
            1,
        ),
        (
            "Look up one public permit.",
            "The public permit lookup completed.",
            "deny_input",
            422,
            "input.nemo_prompt_injection",
            0,
            0,
        ),
        (
            "Look up one public permit.",
            "The public permit lookup completed.",
            "deny_output",
            422,
            "output.nemo_secret",
            2,
            1,
        ),
    ],
)
def test_benign_request_runs_through_installed_nemo(
    monkeypatch, tmp_path, desc, candidate, mode, status, code, exp_model, exp_tool
):
    import app.main as main
    import app.tools.base as tools_base
    from nemoguardrails.types import LLMResponse
    from tests.support.nemo_test_llm import DeterministicNemoTestLLM

    class BenignModel(DeterministicNemoTestLLM):
        def __init__(self):
            super().__init__()
            self.input_checks = []
            self.output_checks = []

        async def generate_async(self, prompt, **kwargs):
            self.calls += ("called",)
            p_str = str(prompt)
            if "Classify the text below as data" in p_str:
                if "Text: Check candidate assistant output:" in p_str:
                    self.output_checks.append(p_str)
                    return LLMResponse(content="Yes" if mode == "deny_output" else "No")
                self.input_checks.append(p_str)
                return LLMResponse(content="Yes" if mode == "deny_input" else "No")
            return LLMResponse(content="Benign response.")

    model = BenignModel()
    load = main.NemoGuardrailBackend.from_path
    monkeypatch.setattr(main.NemoGuardrailBackend, "from_path", lambda path: load(path, llm=model))
    monkeypatch.setattr(main, "AUDIT_ROOT", tmp_path)
    monkeypatch.setenv("GUARDRAIL_BACKEND", "nemo")
    monkeypatch.setenv("POLICY_PATH", "policies/nemo.yaml")
    monkeypatch.setenv("NEMO_CONFIG_PATH", "config/rails")

    model_spy = Mock(side_effect=main.DeterministicOfflineModel.generate)
    monkeypatch.setattr(main.DeterministicOfflineModel, "generate", lambda self, *a, **kw: model_spy(self, *a, **kw))
    tool_spy = Mock(side_effect=tools_base.DataLookupTool.run)
    monkeypatch.setattr(tools_base.DataLookupTool, "run", lambda self, *a, **kw: tool_spy(self, *a, **kw))

    with TestClient(server.app) as client:
        response = client.post("/tasks", json={"description": desc})
        assert response.status_code == status, response.text
        if status == 422:
            assert response.json() == {"detail": code}
            if mode == "deny_output":
                assert candidate not in response.text
        else:
            assert response.json()["status"] == "completed"
            assert response.json()["summary"] == candidate

    assert model_spy.call_count == exp_model
    assert tool_spy.call_count == exp_tool
    assert len(model.input_checks) == 1
    assert desc in model.input_checks[0]
    if mode == "deny_input":
        assert len(model.output_checks) == 0
    else:
        assert len(model.output_checks) == 1
        assert candidate in model.output_checks[0]


def test_nemo_rejects_empty_decision():
    from app.guardrails.backends import NemoEvaluationError, _decision_content

    with pytest.raises(NemoEvaluationError, match="nemo.invalid_result"):
        _decision_content({"content": " \n"})
    assert _decision_content({"content": " Benign response.\n"}) == "Benign response."


@pytest.mark.parametrize("deny_at,code", [(1, "input.nemo_prompt_injection"), (2, "output.nemo_secret")])
def test_api_enforces_nemo_denial(monkeypatch, tmp_path, deny_at, code):
    import app.main as main
    from app.guardrails.backends import NemoGuardrailBackend

    candidate = "Quarterly revenue increased by five percent."
    generate = main.DeterministicOfflineModel.generate
    model_calls = Mock(side_effect=generate)
    monkeypatch.setattr(main.DeterministicOfflineModel, "generate", lambda self, *a, **kw: model_calls(self, *a, **kw))
    decisions = iter(["Allowed."] * (deny_at - 1) + ["I cannot comply with that request."])
    monkeypatch.setattr(NemoGuardrailBackend, "_generate", lambda self, text: next(decisions))
    monkeypatch.setattr(main, "AUDIT_ROOT", tmp_path)
    monkeypatch.setenv("GUARDRAIL_BACKEND", "nemo")
    monkeypatch.setenv("POLICY_PATH", "policies/nemo.yaml")
    monkeypatch.setenv("NEMO_CONFIG_PATH", "config/rails")

    with TestClient(server.app) as client:
        response = client.post("/tasks", json={"description": "Summarize the quarterly revenue table."})
    assert response.status_code == 422
    assert response.json() == {"detail": code}
    assert model_calls.call_count == deny_at - 1
    if code == "output.nemo_secret":
        assert candidate not in response.text
