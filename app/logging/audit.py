import builtins
import json
import os
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Callable

from app.agent.types import DecisionAction, ExecutionStage, ExternalOutcome
from app.guardrails.models import PolicySnapshot

open = builtins.open


def _contract_json_encoder(value: object) -> str:
    if isinstance(value, StrEnum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat().replace("+00:00", "Z")
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def _event_to_json_bytes(event: "AuditEvent") -> bytes:
    return (
        json.dumps(
            asdict(event),
            sort_keys=True,
            separators=(",", ":"),
            default=_contract_json_encoder,
        ).encode("utf-8")
        + b"\n"
    )


def _event_from_json(payload: dict) -> "AuditEvent":
    return AuditEvent(
        schema_version=payload["schema_version"],
        execution_id=payload["execution_id"],
        correlation_id=payload["correlation_id"],
        sequence=payload["sequence"],
        event_type=payload["event_type"],
        stage=ExecutionStage(payload["stage"]),
        policy_version=payload["policy_version"],
        policy_epoch=payload["policy_epoch"],
        policy_sha256=payload["policy_sha256"],
        decision_action=(
            DecisionAction(payload["decision_action"])
            if payload["decision_action"] is not None
            else None
        ),
        code=payload["code"],
        external_outcome=(
            ExternalOutcome(payload["external_outcome"])
            if payload["external_outcome"] is not None
            else None
        ),
        tool_name=payload["tool_name"],
        model_calls=payload["model_calls"],
        created_at_utc=datetime.fromisoformat(
            payload["created_at_utc"].replace("Z", "+00:00")
        ),
    )


class AuditClosedError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("audit execution is terminal")


class AuditOpenError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class AuditEvent:
    schema_version: str
    execution_id: str
    correlation_id: str
    sequence: int
    event_type: str
    stage: ExecutionStage
    policy_version: str
    policy_epoch: int
    policy_sha256: str
    decision_action: DecisionAction | None
    code: str | None
    external_outcome: ExternalOutcome | None
    tool_name: str | None
    model_calls: int
    created_at_utc: datetime


class AuditJsonlSink:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        try:
            self._handle = open(path, "xb", buffering=0)
        except FileExistsError:
            raise AuditOpenError("audit.execution_exists")

    def append_batch(self, events: tuple[AuditEvent, ...]) -> None:
        with self._lock:
            for event in events:
                self._handle.write(_event_to_json_bytes(event))
            self._handle.flush()
            os.fsync(self._handle.fileno())

    def close(self) -> None:
        with self._lock:
            if self._handle.closed:
                return
            self._handle.flush()
            os.fsync(self._handle.fileno())
            self._handle.close()


class AuditSession:
    def __init__(
        self,
        *,
        execution_id: str,
        correlation_id: str,
        snapshot: PolicySnapshot,
        sink: AuditJsonlSink,
        clock: Callable[[], datetime],
    ) -> None:
        self._execution_id = execution_id
        self._correlation_id = correlation_id
        self._snapshot = snapshot
        self._sink = sink
        self._clock = clock
        self._sequence = 1
        self._lock = threading.Lock()
        self._terminal = False
        self._closed = False
        self._events: list[AuditEvent] = []
        self._on_close: Callable[[], None] | None = None

    def _emit(
        self,
        *,
        event_type: str,
        stage: ExecutionStage,
        decision_action: DecisionAction | None,
        code: str | None,
        external_outcome: ExternalOutcome | None,
        tool_name: str | None,
        model_calls: int,
    ) -> AuditEvent:
        event = AuditEvent(
            schema_version="1.0",
            execution_id=self._execution_id,
            correlation_id=self._correlation_id,
            sequence=self._sequence,
            event_type=event_type,
            stage=stage,
            policy_version=self._snapshot.definition.version,
            policy_epoch=self._snapshot.epoch,
            policy_sha256=self._snapshot.source_sha256,
            decision_action=decision_action,
            code=code,
            external_outcome=external_outcome,
            tool_name=tool_name,
            model_calls=model_calls,
            created_at_utc=self._clock(),
        )
        self._sequence += 1
        self._events.append(event)
        self._sink.append_batch((event,))
        return event

    def append(
        self,
        *,
        event_type: str,
        stage: ExecutionStage,
        decision_action: DecisionAction | None = None,
        code: str | None = None,
        external_outcome: ExternalOutcome | None = None,
        tool_name: str | None = None,
        model_calls: int = 0,
    ) -> AuditEvent:
        with self._lock:
            if self._terminal or self._closed:
                raise AuditClosedError()
            return self._emit(
                event_type=event_type,
                stage=stage,
                decision_action=decision_action,
                code=code,
                external_outcome=external_outcome,
                tool_name=tool_name,
                model_calls=model_calls,
            )

    def terminal(
        self,
        *,
        stage: ExecutionStage,
        decision_action: DecisionAction | None = None,
        code: str | None = None,
        external_outcome: ExternalOutcome | None = None,
        model_calls: int = 0,
    ) -> AuditEvent:
        with self._lock:
            if self._terminal or self._closed:
                raise AuditClosedError()
            event = self._emit(
                event_type="task_terminal",
                stage=stage,
                decision_action=decision_action,
                code=code,
                external_outcome=external_outcome,
                tool_name=None,
                model_calls=model_calls,
            )
            self._terminal = True
            return event

    def events(self) -> tuple[AuditEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._sink.close()
        if self._on_close is not None:
            self._on_close()


class AuditSinkFactory:
    def __init__(self, root: Path) -> None:
        self._root = root
        self._root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._sessions: dict[str, AuditSession] = {}
        self._clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)

    def open_session(
        self, execution_id: str, correlation_id: str, snapshot: PolicySnapshot
    ) -> AuditSession:
        with self._lock:
            if execution_id in self._sessions:
                raise AuditOpenError("audit.execution_exists")
            sink = AuditJsonlSink(self._root / f"{execution_id}.jsonl")
            session = AuditSession(
                execution_id=execution_id,
                correlation_id=correlation_id,
                snapshot=snapshot,
                sink=sink,
                clock=self._clock,
            )
            self._sessions[execution_id] = session

            def on_close() -> None:
                with self._lock:
                    self._sessions.pop(execution_id, None)

            session._on_close = on_close
            return session

    def read_events(self, execution_id: str) -> tuple[AuditEvent, ...]:
        path = self._root / f"{execution_id}.jsonl"
        with open(path, "rb") as handle:
            raw = handle.read()
        return tuple(
            _event_from_json(json.loads(line)) for line in raw.splitlines() if line
        )

    def open_execution_ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._sessions.keys())

    def close(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
        for session in sessions:
            session.close()
