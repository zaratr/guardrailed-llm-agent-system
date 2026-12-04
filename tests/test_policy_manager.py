import json
from dataclasses import replace, FrozenInstanceError
import threading
import time
from concurrent.futures import ThreadPoolExecutor
import pytest
from types import MappingProxyType
from uuid import UUID

from app.agent.attempts import AttemptRunner
from app.agent.service import GuardedRuntimeService
from app.agent.types import (
    DecisionAction,
    ExecutionStage,
    ExecutionStatus,
    GuardedExecutionResult,
)
from app.guardrails.models import PolicySnapshot, CheckName
from app.guardrails.manager import PolicyManager, PolicyValidationError
from app.guardrails.policy import GuardrailEngine
from app.logging.audit import AuditSinkFactory
from tests.support.blocking_attempts import (
    BlockingModel,
    TransitionRecorder,
    WorkerStartGate,
)
from tests.support.contract_fixtures import (
    EXPECTED_POLICY,
    NEW_BYTES,
    NEW_SHA,
    OLD_BYTES,
    OLD_SHA,
    SAFE_FINAL,
    SAFE_TASK,
    UUID1,
    UUID2,
    RecordingModel,
    clock,
    events_for,
)

def test_exact_default_policy_normalizes_to_immutable_snapshot(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_bytes(OLD_BYTES)
    manager = PolicyManager(path)
    actual = manager.snapshot()
    
    assert actual == PolicySnapshot(EXPECTED_POLICY, 1, OLD_SHA)
    assert manager.snapshot() is actual
    assert type(actual.definition.allowed_tools_by_role) is MappingProxyType
    assert actual.definition.allowed_tools_by_role == {"analyst": ("data_lookup",), "red-team": ("data_lookup",), "viewer": ()}
    with pytest.raises(FrozenInstanceError, match=r"^cannot assign to field 'epoch'$"): actual.epoch = 2
    with pytest.raises(TypeError, match=r"^'mappingproxy' object does not support item assignment$"): actual.definition.allowed_tools_by_role["viewer"] = ("data_lookup",)
    with pytest.raises(TypeError, match=r"^'tuple' object does not support item assignment$"): actual.definition.checks[0] = CheckName.SECRETS
    assert manager.snapshot() == PolicySnapshot(EXPECTED_POLICY, 1, OLD_SHA)

def test_strict_policy_schema_rejects_each_unknown_or_missing_key(tmp_path):
    BASE = {"policy":{"name":"financial-advice","version":"2.0.0","allowed_models":["llama3.2:1b"],"checks":["pii","prompt_injection","secrets","toxicity"],"fail_action":"redact","allowed_tools_by_role":{"analyst":["data_lookup"],"red-team":["data_lookup"],"viewer":[]},"max_tool_calls":1,"semantic_backend":"policy"}}

    import copy
    
    mutations = []
    
    def add(cb):
        m = copy.deepcopy(BASE)
        cb(m)
        mutations.append(m)

    # 1. mutated["extra"]=1
    add(lambda m: m.update({"extra": 1}))
    # 2. del mutated["policy"]
    add(lambda m: m.pop("policy"))
    # 3. mutated["policy"]["debug"]=True
    add(lambda m: m["policy"].update({"debug": True}))
    
    # 4–11. one row for del mutated["policy"][key], where key iterates exactly ("name","version","allowed_models","checks","fail_action","allowed_tools_by_role","max_tool_calls","semantic_backend").
    for key in ("name","version","allowed_models","checks","fail_action","allowed_tools_by_role","max_tool_calls","semantic_backend"):
        add(lambda m, k=key: m["policy"].pop(k))
        
    # 12–13. mutated=None; mutated=[]
    mutations.append(None)
    mutations.append([])
    
    # 14. mutated["policy"]=[]
    add(lambda m: m.update({"policy": []}))
    
    # 15–22. set name=1, version=1, allowed_models="llama3.2:1b", checks="pii", fail_action=[], allowed_tools_by_role=[], max_tool_calls=[], semantic_backend=[]
    add(lambda m: m["policy"].update({"name": 1}))
    add(lambda m: m["policy"].update({"version": 1}))
    add(lambda m: m["policy"].update({"allowed_models": "llama3.2:1b"}))
    add(lambda m: m["policy"].update({"checks": "pii"}))
    add(lambda m: m["policy"].update({"fail_action": []}))
    add(lambda m: m["policy"].update({"allowed_tools_by_role": []}))
    add(lambda m: m["policy"].update({"max_tool_calls": []}))
    add(lambda m: m["policy"].update({"semantic_backend": []}))
    
    # 23–27. set name="", name=" financial-advice", version=" ", allowed_models=[""], allowed_models=[" llama3.2:1b"]
    add(lambda m: m["policy"].update({"name": ""}))
    add(lambda m: m["policy"].update({"name": " financial-advice"}))
    add(lambda m: m["policy"].update({"version": " "}))
    add(lambda m: m["policy"].update({"allowed_models": [""]}))
    add(lambda m: m["policy"].update({"allowed_models": [" llama3.2:1b"]}))
    
    # 28–31. set allowed_tools_by_role={"":[]}, {" analyst":[]}, {"analyst":[""]}, {"analyst":[" data_lookup"]}
    add(lambda m: m["policy"].update({"allowed_tools_by_role": {"": []}}))
    add(lambda m: m["policy"].update({"allowed_tools_by_role": {" analyst": []}}))
    add(lambda m: m["policy"].update({"allowed_tools_by_role": {"analyst": [""]}}))
    add(lambda m: m["policy"].update({"allowed_tools_by_role": {"analyst": [" data_lookup"]}}))
    
    # 32–34. set allowed_models=[], checks=[], allowed_tools_by_role={}
    add(lambda m: m["policy"].update({"allowed_models": []}))
    add(lambda m: m["policy"].update({"checks": []}))
    add(lambda m: m["policy"].update({"allowed_tools_by_role": {}}))
    
    # 35–37. set allowed_models=["llama3.2:1b","llama3.2:1b"], checks=["pii","pii"], allowed_tools_by_role={"analyst":["data_lookup","data_lookup"]}
    add(lambda m: m["policy"].update({"allowed_models": ["llama3.2:1b", "llama3.2:1b"]}))
    add(lambda m: m["policy"].update({"checks": ["pii", "pii"]}))
    add(lambda m: m["policy"].update({"allowed_tools_by_role": {"analyst": ["data_lookup", "data_lookup"]}}))
    
    # 38–40. set checks=["hallucination"], semantic_backend="other", fail_action="allow"
    add(lambda m: m["policy"].update({"checks": ["hallucination"]}))
    add(lambda m: m["policy"].update({"semantic_backend": "other"}))
    add(lambda m: m["policy"].update({"fail_action": "allow"}))
    
    # 41–44. set max_tool_calls=-1, 33, True, "1"
    add(lambda m: m["policy"].update({"max_tool_calls": -1}))
    add(lambda m: m["policy"].update({"max_tool_calls": 33}))
    add(lambda m: m["policy"].update({"max_tool_calls": True}))
    add(lambda m: m["policy"].update({"max_tool_calls": "1"}))
    
    # 45–48. set allowed_models=[1], checks=[1], allowed_tools_by_role={"analyst":"data_lookup"}, allowed_tools_by_role={1:[]}
    add(lambda m: m["policy"].update({"allowed_models": [1]}))
    add(lambda m: m["policy"].update({"checks": [1]}))
    add(lambda m: m["policy"].update({"allowed_tools_by_role": {"analyst": "data_lookup"}}))
    add(lambda m: m["policy"].update({"allowed_tools_by_role": {1: []}}))

    assert len(mutations) == 48

    for mutated in mutations:
        payload = json.dumps(mutated, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
        path = tmp_path / "policy.yaml"
        path.write_bytes(payload)
        with pytest.raises(PolicyValidationError, match=r"^policy\.invalid_schema$") as caught:
            PolicyManager(path)
        assert type(caught.value) is PolicyValidationError
        assert caught.value.code == "policy.invalid_schema"
        assert str(caught.value) == "policy.invalid_schema"
        assert repr(payload) not in repr(caught.value)
        assert str(path) not in repr(caught.value)


def test_failed_reload_preserves_snapshot_identity_epoch_and_sha(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_bytes(OLD_BYTES)
    manager = PolicyManager(path)
    before = manager.snapshot()
    
    tmp = tmp_path/"bad.tmp"
    tmp.write_bytes(b"policy: [\n")
    tmp.replace(path)
    
    with pytest.raises(PolicyValidationError, match=r"^policy\.invalid_schema$") as caught:
        manager.reload()
    assert type(caught.value) is PolicyValidationError
    assert caught.value.code == "policy.invalid_schema"
    after = manager.snapshot()
    assert after is before
    assert after == PolicySnapshot(EXPECTED_POLICY, 1, OLD_SHA)

def test_reload_publishes_one_new_epoch_atomically(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_bytes(OLD_BYTES)
    manager = PolicyManager(path)
    before = manager.snapshot()
    
    replacement = tmp_path / "new.yaml"
    replacement.write_bytes(NEW_BYTES)
    replacement.replace(path)
    
    published = manager.reload()
    NEW_POLICY = replace(EXPECTED_POLICY, version="2.0.1")
    assert published == PolicySnapshot(NEW_POLICY, 2, NEW_SHA)
    assert published is manager.snapshot()
    assert published is not before
    assert before == PolicySnapshot(EXPECTED_POLICY, 1, OLD_SHA)

def test_concurrent_snapshot_readers_observe_only_complete_old_or_new_values(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_bytes(OLD_BYTES)
    manager = PolicyManager(path)
    
    NEW_POLICY = replace(EXPECTED_POLICY, version="2.0.1")
    
    barrier = threading.Barrier(33)
    
    def worker():
        barrier.wait()
        results = []
        for _ in range(2000):
            snap = manager.snapshot()
            results.append((snap.epoch, snap.definition.version, snap.source_sha256))
        return results

    observed = []
    with ThreadPoolExecutor(max_workers=32) as executor:
        futures = [executor.submit(worker) for _ in range(32)]
        barrier.wait()
        
        replacement = tmp_path / "new.yaml"
        replacement.write_bytes(NEW_BYTES)
        replacement.replace(path)
        manager.reload()
        
        for f in futures:
            observed.extend(f.result(timeout=10))

    allowed = {(1, "2.0.0", OLD_SHA), (2, "2.0.1", NEW_SHA)}
    assert observed
    assert set(observed) <= allowed
    assert manager.snapshot() == PolicySnapshot(NEW_POLICY, 2, NEW_SHA)


def test_execution_uses_one_snapshot_while_reload_occurs(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_bytes(OLD_BYTES)
    manager = PolicyManager(path)

    gate = WorkerStartGate()
    trace = TransitionRecorder()
    model = BlockingModel(SAFE_FINAL, gate, trace)
    execution_uuids = iter(
        UUID(f"00000000-0000-0000-0000-{n:012d}") for n in range(1, 1000)
    )

    def fresh_uuid_factory() -> UUID:
        return next(execution_uuids)

    audit_factory_a = AuditSinkFactory(tmp_path / "audit-a")
    runtime_a = GuardedRuntimeService(
        policy_manager=manager,
        engine=GuardrailEngine(),
        model=model,
        tools=MappingProxyType({}),
        audit_sink_factory=audit_factory_a,
        attempt_runner=AttemptRunner(time.monotonic),
        provider_timeout_seconds=0.05,
        uuid_factory=fresh_uuid_factory,
        clock=clock,
    )
    runtime_b = None
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            future_a = pool.submit(runtime_a.execute, SAFE_TASK, (), "corr-a")
            assert gate.entered.wait(2.0) is True
            replacement = tmp_path / "new.yaml"
            replacement.write_bytes(NEW_BYTES)
            replacement.replace(path)
            published = manager.reload()
            gate.release.set()
            result_a = future_a.result(timeout=2.0)

        NEW_POLICY = replace(EXPECTED_POLICY, version="2.0.1")
        audit_factory_b = AuditSinkFactory(tmp_path / "audit-b")
        runtime_b = GuardedRuntimeService(
            policy_manager=manager,
            engine=GuardrailEngine(),
            model=RecordingModel((SAFE_FINAL,)),
            tools=MappingProxyType({}),
            audit_sink_factory=audit_factory_b,
            attempt_runner=AttemptRunner(time.monotonic),
            provider_timeout_seconds=0.05,
            uuid_factory=fresh_uuid_factory,
            clock=clock,
        )
        result_b = runtime_b.execute(SAFE_TASK, (), "corr-b")

        assert result_a == GuardedExecutionResult(
            "00000000-0000-0000-0000-000000000001",
            "corr-a",
            "2.0.0",
            1,
            OLD_SHA,
            ExecutionStatus.COMPLETED,
            ExecutionStage.COMPLETED,
            DecisionAction.ALLOW,
            None,
            None,
            1,
            (),
            "Quarterly revenue increased by five percent.",
        )
        assert published == PolicySnapshot(NEW_POLICY, 2, NEW_SHA)
        assert result_b == GuardedExecutionResult(
            "00000000-0000-0000-0000-000000000002",
            "corr-b",
            "2.0.1",
            2,
            NEW_SHA,
            ExecutionStatus.COMPLETED,
            ExecutionStage.COMPLETED,
            DecisionAction.ALLOW,
            None,
            None,
            1,
            (),
            "Quarterly revenue increased by five percent.",
        )
        assert {
            (event.policy_version, event.policy_epoch, event.policy_sha256)
            for event in events_for(audit_factory_a, result_a.execution_id)
        } == {("2.0.0", 1, OLD_SHA)}
        assert {
            (event.policy_version, event.policy_epoch, event.policy_sha256)
            for event in events_for(audit_factory_b, result_b.execution_id)
        } == {("2.0.1", 2, NEW_SHA)}
        assert manager.snapshot() is published
    finally:
        gate.release.set()
        runtime_a.close()
        if runtime_b is not None:
            runtime_b.close()
