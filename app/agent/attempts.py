import os
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from threading import Event, Lock
from typing import Any, Generic, TypeVar

T = TypeVar("T")

class AttemptKind(StrEnum):
    PROVIDER = "provider"
    TOOL = "tool"

class AttemptState(StrEnum):
    CREATED = "created"
    DISPATCHED = "dispatched"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT_NOT_STARTED = "timed_out_not_started"
    TIMED_OUT_UNKNOWN = "timed_out_unknown"

TERMINAL_ATTEMPT_STATES = frozenset({
    AttemptState.SUCCEEDED,
    AttemptState.FAILED,
    AttemptState.TIMED_OUT_NOT_STARTED,
    AttemptState.TIMED_OUT_UNKNOWN,
})

@dataclass(slots=True, eq=False)
class AttemptRecord(Generic[T]):
    attempt_id: str
    kind: AttemptKind
    state: AttemptState = AttemptState.CREATED
    value: T | None = None
    error_code: str | None = None
    _lock: Lock = field(default_factory=Lock, repr=False)
    _done: Event = field(default_factory=Event, repr=False)

    def compare_and_set(
        self,
        expected: AttemptState,
        replacement: AttemptState,
        *,
        value: T | None = None,
        error_code: str | None = None,
    ) -> bool:
        with self._lock:
            allowed = {
                (AttemptState.CREATED, AttemptState.DISPATCHED),
                (AttemptState.CREATED, AttemptState.TIMED_OUT_NOT_STARTED),
                (AttemptState.DISPATCHED, AttemptState.SUCCEEDED),
                (AttemptState.DISPATCHED, AttemptState.FAILED),
                (AttemptState.DISPATCHED, AttemptState.TIMED_OUT_UNKNOWN),
            }
            if (expected, replacement) not in allowed:
                raise ValueError("invalid attempt transition")
                
            if self.state != expected:
                return False

            if replacement == AttemptState.SUCCEEDED:
                if error_code is not None:
                    raise ValueError("invalid attempt terminal payload")
            elif replacement in {AttemptState.FAILED, AttemptState.TIMED_OUT_NOT_STARTED, AttemptState.TIMED_OUT_UNKNOWN}:
                if value is not None:
                    raise ValueError("invalid attempt terminal payload")
            else:
                if value is not None or error_code is not None:
                    raise ValueError("invalid attempt terminal payload")

            if self.state != expected:
                return False

            self.state = replacement
            if value is not None:
                self.value = value
            if error_code is not None:
                self.error_code = error_code
                
            if replacement in TERMINAL_ATTEMPT_STATES:
                self._done.set()
                
            return True

    def snapshot(self) -> tuple[AttemptState, T | None, str | None]:
        with self._lock:
            return self.state, self.value, self.error_code

    def wait(self, timeout_seconds: float) -> bool:
        return self._done.wait(timeout_seconds)

class AttemptRunner:
    def __init__(self, monotonic: Callable[[], float],
                 before_dispatch: Callable[[], None] | None = None,
                 transition_recorder: Callable[[AttemptState, AttemptState, bool], None] | None = None):
        self._monotonic = monotonic
        self._before_dispatch = before_dispatch
        self._transition_recorder = transition_recorder
        self._lock = Lock()
        self._live: set[tuple[threading.Thread, AttemptRecord[Any]]] = set()
        self._closed = False

    def run(
        self,
        record: AttemptRecord[T],
        timeout_seconds: float,
        operation: Callable[[], T],
        map_error: Callable[[BaseException], str],
    ) -> AttemptRecord[T]:
        if type(timeout_seconds) == bool or timeout_seconds <= 0 or timeout_seconds > 60:
            raise ValueError("invalid attempt timeout")
            
        with self._lock:
            if self._closed:
                raise RuntimeError("attempt runner is closed")

        deadline = self._monotonic() + timeout_seconds
        
        def worker() -> None:
            me = threading.current_thread()
            try:
                try:
                    if self._before_dispatch:
                        self._before_dispatch()
                except BaseException as exc:
                    if isinstance(exc, (KeyboardInterrupt, SystemExit, GeneratorExit)):
                        raise
                    code = map_error(exc)
                    st = record.snapshot()[0]
                    # We have to transition to FAILED
                    cas_res = record.compare_and_set(st, AttemptState.FAILED, error_code=code)
                    if self._transition_recorder:
                        self._transition_recorder(st, AttemptState.FAILED, cas_res)
                    return

                cas_res = record.compare_and_set(AttemptState.CREATED, AttemptState.DISPATCHED)
                if self._transition_recorder:
                    self._transition_recorder(AttemptState.CREATED, AttemptState.DISPATCHED, cas_res)
                
                if not cas_res:
                    return

                try:
                    val = operation()
                except BaseException as exc:
                    if isinstance(exc, (KeyboardInterrupt, SystemExit, GeneratorExit)):
                        raise
                    code = map_error(exc)
                    cas_res2 = record.compare_and_set(AttemptState.DISPATCHED, AttemptState.FAILED, error_code=code)
                    if self._transition_recorder:
                        self._transition_recorder(AttemptState.DISPATCHED, AttemptState.FAILED, cas_res2)
                    return

                cas_res3 = record.compare_and_set(AttemptState.DISPATCHED, AttemptState.SUCCEEDED, value=val)
                if self._transition_recorder:
                    self._transition_recorder(AttemptState.DISPATCHED, AttemptState.SUCCEEDED, cas_res3)

            finally:
                with self._lock:
                    self._live.discard((me, record))

        t = threading.Thread(name=f"external-attempt-{record.attempt_id}", daemon=True, target=worker)
        with self._lock:
            self._live.add((t, record))
        t.start()

        remaining = max(0.0, deadline - self._monotonic())
        if not record.wait(remaining):
            state = record.snapshot()[0]
            if state == AttemptState.CREATED:
                code = "provider.timeout" if record.kind == AttemptKind.PROVIDER else "tool.timeout"
                cas_timeout = record.compare_and_set(AttemptState.CREATED, AttemptState.TIMED_OUT_NOT_STARTED, error_code=code)
                if self._transition_recorder:
                    self._transition_recorder(AttemptState.CREATED, AttemptState.TIMED_OUT_NOT_STARTED, cas_timeout)
                if cas_timeout:
                    return record
                
            code2 = "provider.timeout" if record.kind == AttemptKind.PROVIDER else "tool.outcome_unknown"
            cas_timeout2 = record.compare_and_set(AttemptState.DISPATCHED, AttemptState.TIMED_OUT_UNKNOWN, error_code=code2)
            if self._transition_recorder:
                self._transition_recorder(AttemptState.DISPATCHED, AttemptState.TIMED_OUT_UNKNOWN, cas_timeout2)
        else:
            t.join(1.0)
            with self._lock:
                if (t, record) in self._live:
                    self._live.discard((t, record))

        return record

    def close(self) -> None:
        with self._lock:
            self._closed = True
            for entry in list(self._live):
                if not entry[0].is_alive():
                    self._live.discard(entry)

    def live_attempt_ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(r.attempt_id for t, r in self._live)

    def worker_for_test(self, attempt_id: str) -> threading.Thread:
        if os.environ.get("GUARDRAILED_TEST_MODE") != "1":
            raise RuntimeError("test context factory is disabled")
        with self._lock:
            for t, r in self._live:
                if r.attempt_id == attempt_id:
                    return t
        raise KeyError(attempt_id)
