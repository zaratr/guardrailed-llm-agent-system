"""Minimal Ollama HTTP client with bounded requests and strict response validation."""
from __future__ import annotations

import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from typing import Optional, Dict, Any
from app.models import ModelClient, ModelResponse

class OllamaClient(ModelClient):
    def __init__(self, base_url: str = "http://localhost:11434", timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def generate(self, prompt: str, system: Optional[str] = None, tools: Optional[list] = None, model: str = "llama3") -> ModelResponse:
        data = {"model": model, "prompt": prompt, "stream": False}
        if system:
            data["system"] = system
        
        payload = json.dumps(data).encode("utf-8")
        request = Request(
            f"{self.base_url}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
        except (TimeoutError, URLError) as exc:
            if isinstance(exc, URLError) and isinstance(exc.reason, TimeoutError):
                return ModelResponse(content="", error="Provider timeout")
            if "timed out" in str(exc).lower():
                return ModelResponse(content="", error="Provider timeout")
            return ModelResponse(content="", error=f"Provider error: {exc}")
        except (HTTPError, json.JSONDecodeError) as exc:
            return ModelResponse(content="", error=f"Provider error: {exc}")
            
        generated = body.get("response")
        if not isinstance(generated, str):
            return ModelResponse(content="", error="Provider error: Ollama response did not contain a string 'response' field")
        return ModelResponse(content=generated, raw_response=body)
