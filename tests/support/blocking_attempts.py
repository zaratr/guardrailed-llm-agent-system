from __future__ import annotations
import threading
from typing import Any, Mapping

from app.agent.attempts import AttemptState
from app.models.base import ModelResponse
from app.tools.base import ToolInvocation

class ManualClock:
    def __init__(self, start: float):
        self._time = float(start)
        self._lock = threading.Lock()
        
    def __call__(self) -> float:
        with self._lock:
            return self._time
            
    def advance(self, seconds: float) -> None:
        if type(seconds) == bool or seconds < 0:
            raise ValueError("invalid clock advance")
        with self._lock:
            self._time += float(seconds)

class TransitionRecorder:
    def __init__(self):
        self._lock = threading.Lock()
        self._records: list[tuple[AttemptState, AttemptState, bool]] = []
        
    def record(self, source: AttemptState, target: AttemptState, won: bool) -> None:
        with self._lock:
            self._records.append((source, target, bool(won)))
            
    def snapshot(self) -> tuple[tuple[AttemptState, AttemptState, bool], ...]:
        with self._lock:
            return tuple(self._records)

class WorkerStartGate:
    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()
        
    def before_dispatch(self) -> None:
        self.entered.set()
        if self.release.wait(2.0) is not True:
            raise RuntimeError("gate release timed out")

class BlockingModel:
    def __init__(self, response: ModelResponse, gate: WorkerStartGate, recorder: TransitionRecorder):
        self.response = response
        self.gate = gate
        self.recorder = recorder
        self._lock = threading.Lock()
        self._calls: list[tuple[tuple[Mapping[str, Any], ...], str, str]] = []
        
    def generate(self, messages: tuple[Mapping[str, Any], ...], model: str, attempt_id: str) -> ModelResponse:
        with self._lock:
            self._calls.append((messages, model, attempt_id))
        self.gate.before_dispatch()
        return self.response
        
    @property
    def calls(self):
        with self._lock:
            return tuple(self._calls)

class BlockingTool:
    def __init__(self, result: Mapping[str, Any], gate: WorkerStartGate, recorder: TransitionRecorder, risk: str = "non_idempotent"):
        self.result = result
        self.gate = gate
        self.recorder = recorder
        self.risk = risk
        self._lock = threading.Lock()
        self._calls: list[ToolInvocation] = []
        
    def run(self, invocation: ToolInvocation) -> Mapping[str, Any]:
        with self._lock:
            self._calls.append(invocation)
        self.gate.before_dispatch()
        return self.result
        
    @property
    def calls(self):
        with self._lock:
            return tuple(self._calls)
