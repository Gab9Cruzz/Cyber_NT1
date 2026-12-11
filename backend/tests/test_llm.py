"""Proveedor LLM opcional: desactivado por defecto, anonimiza y nunca falla."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, ClassVar

import anthropic
import httpx2
import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.services import llm

AGGREGATES: dict[str, Any] = {
    "date": "2026-12-10",
    "total_bytes": 1234,
    "alerts_by_rule": {"port_scan desde 192.168.1.66": 1},
    "anomalies": ["Pico de tráfico de 02:00:00:00:00:10 hacia 203.0.113.99"],
    "top_domains": ["example.com"],
    "devices": [{"ip": "192.168.1.10", "hostname": "laptop-ana"}],
}


def _settings(**kw: Any) -> Settings:
    return Settings(_env_file=None, **kw)


class FakeMessages:
    def __init__(self, result: Any) -> None:
        self.result = result
        self.calls: list[dict[str, Any]] = []

    async def create(self, **kw: Any) -> Any:
        self.calls.append(kw)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class FakeClient:
    instances: ClassVar[list[FakeClient]] = []
    result: ClassVar[Any] = None

    def __init__(self, **kw: Any) -> None:
        self.kwargs = kw
        self.beta = SimpleNamespace(messages=FakeMessages(FakeClient.result))
        self.closed = False
        FakeClient.instances.append(self)

    async def close(self) -> None:
        self.closed = True


@pytest.fixture
def fake_client(monkeypatch: pytest.MonkeyPatch) -> type[FakeClient]:
    FakeClient.instances = []
    monkeypatch.setattr(anthropic, "AsyncAnthropic", FakeClient)
    return FakeClient


def _response(text: str, stop: str = "end_turn") -> Any:
    return SimpleNamespace(stop_reason=stop, content=[SimpleNamespace(type="text", text=text)])


def test_anonymize_drops_identifiers_and_unknown_keys() -> None:
    out = llm.anonymize(AGGREGATES, include_domains=False)
    assert "devices" not in out
    assert "top_domains" not in out
    flat = repr(out)
    assert "192.168" not in flat and "203.0.113" not in flat and "02:00:00" not in flat
    assert out["alerts_by_rule"] == {"port_scan desde [ip]": 1}


def test_anonymize_domains_only_with_opt_in() -> None:
    assert llm.anonymize(AGGREGATES, include_domains=True)["top_domains"] == ["example.com"]


async def test_disabled_by_default_makes_no_call(fake_client: type[FakeClient]) -> None:
    assert await llm.summarize_report(_settings(), AGGREGATES) is None
    assert await llm.summarize_report(_settings(llm_enabled=True), AGGREGATES) is None
    assert fake_client.instances == []


async def test_enabled_sends_only_anonymized_payload(fake_client: type[FakeClient]) -> None:
    fake_client.result = _response("  Resumen del día.  ")
    settings = _settings(llm_enabled=True, llm_api_key=SecretStr("k"))
    assert await llm.summarize_report(settings, AGGREGATES) == "Resumen del día."
    client = fake_client.instances[0]
    assert client.closed
    call = client.beta.messages.calls[0]
    assert call["model"] == llm.DEFAULT_MODELS["anthropic"]
    body = call["messages"][0]["content"]
    assert "192.168" not in body and "laptop-ana" not in body and "example.com" not in body


async def test_refusal_and_api_errors_fall_back(fake_client: type[FakeClient]) -> None:
    settings = _settings(llm_enabled=True, llm_api_key=SecretStr("k"))
    fake_client.result = _response("x", stop="refusal")
    assert await llm.summarize_report(settings, AGGREGATES) is None
    request = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
    fake_client.result = anthropic.APIConnectionError(request=request)
    assert await llm.summarize_report(settings, AGGREGATES) is None
    assert all(c.closed for c in fake_client.instances)


class FakeGeminiModels:
    def __init__(self, result: Any) -> None:
        self.result = result
        self.calls: list[dict[str, Any]] = []

    async def generate_content(self, **kw: Any) -> Any:
        self.calls.append(kw)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class FakeGeminiClient:
    instances: ClassVar[list[FakeGeminiClient]] = []
    result: ClassVar[Any] = None

    def __init__(self, **kw: Any) -> None:
        self.kwargs = kw
        self.closed = False

        async def aclose() -> None:
            self.closed = True

        self.aio = SimpleNamespace(models=FakeGeminiModels(FakeGeminiClient.result), aclose=aclose)
        FakeGeminiClient.instances.append(self)


@pytest.fixture
def fake_gemini(monkeypatch: pytest.MonkeyPatch) -> type[FakeGeminiClient]:
    from google import genai

    FakeGeminiClient.instances = []
    monkeypatch.setattr(genai, "Client", FakeGeminiClient)
    return FakeGeminiClient


def _gemini_settings() -> Settings:
    return _settings(llm_enabled=True, llm_provider="gemini", llm_api_key=SecretStr("k"))


def _gemini_response(text: str, finish: str = "STOP") -> Any:
    from google.genai import types

    candidate = SimpleNamespace(finish_reason=types.FinishReason[finish])
    return SimpleNamespace(candidates=[candidate], text=text)


async def test_gemini_sends_only_anonymized_payload(fake_gemini: type[FakeGeminiClient]) -> None:
    fake_gemini.result = _gemini_response(" Resumen. ")
    settings = _gemini_settings()
    assert await llm.summarize_report(settings, AGGREGATES) == "Resumen."
    client = fake_gemini.instances[0]
    assert client.closed
    call = client.aio.models.calls[0]
    assert call["model"] == llm.DEFAULT_MODELS["gemini"]
    assert "192.168" not in call["contents"] and "laptop-ana" not in call["contents"]


async def test_gemini_errors_and_blocks_fall_back(fake_gemini: type[FakeGeminiClient]) -> None:
    from google.genai import errors

    settings = _gemini_settings()
    fake_gemini.result = _gemini_response("x", finish="SAFETY")
    assert await llm.summarize_report(settings, AGGREGATES) is None
    fake_gemini.result = errors.ClientError(429, {"error": {"message": "quota"}})
    assert await llm.summarize_report(settings, AGGREGATES) is None
    fake_gemini.result = TimeoutError()
    assert await llm.summarize_report(settings, AGGREGATES) is None
    assert all(c.closed for c in fake_gemini.instances)
