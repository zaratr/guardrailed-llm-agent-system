"""FastAPI server submitting tasks to the guarded runtime (R4 call-site migration).

The runtime is injected into ``submit_task`` and ``execute`` is called
exactly once per request.  Per the contract S6.3 migration table this is
only the call-site migration: the exact v1 API schema, lifespan/startup,
correlation middleware, and route set are owned by R7.  The legacy
``/policy`` and ``POST /policy/reload`` endpoints are removed because
their implementation path (a directly reachable policy manager) no longer
exists after the migration; there is no public HTTP reload endpoint.
"""
from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from app.agent.service import GuardedRuntimeService
from app.agent.types import ExecutionStatus, Task
from app.main import build_runtime

@asynccontextmanager
async def lifespan(app: FastAPI):
    runtime = build_runtime()
    app.state.runtime = runtime
    try:
        yield
    finally:
        del app.state.runtime
        runtime.close()


app = FastAPI(title="Guardrailed LLM Agent System", version="1.0.0", lifespan=lifespan)


def get_runtime(request: Request) -> GuardedRuntimeService:
    return request.app.state.runtime


# -- Request/response models -------------------------------------------------

class TaskRequest(BaseModel):
    """Inbound task for the guarded runtime."""
    description: str = Field(..., description="What the agent should do")
    role: str = Field("analyst", description="Caller role (audits)")
    model: str = Field("llama3.2:1b", description="Requested model (checked against allowed_models)")
    parameters: Dict[str, Any] = Field(default_factory=dict)


class TaskResponse(BaseModel):
    """The guarded execution result summary."""
    task_id: str
    status: str
    summary: str | None


# -- Endpoints ---------------------------------------------------------------

@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/tasks", response_model=TaskResponse)
def submit_task(
    req: TaskRequest,
    runtime: GuardedRuntimeService = Depends(get_runtime),
) -> TaskResponse:
    """Submit the task through the guarded runtime; execute is called once."""
    task = Task(
        task_id=f"task-{uuid.uuid4().hex[:8]}",
        description=req.description,
        role=req.role,
        model=req.model,
        parameters=req.parameters,
    )
    result = runtime.execute(task)
    if result.status is ExecutionStatus.BLOCKED:
        raise HTTPException(status_code=422, detail=result.violation_code)
    if result.status is ExecutionStatus.ERROR:
        raise HTTPException(status_code=503, detail=result.error_code)
    return TaskResponse(
        task_id=task.task_id,
        status=result.status.value,
        summary=result.safe_response,
    )
