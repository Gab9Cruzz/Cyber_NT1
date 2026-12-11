"""Proveedor LLM opcional para redactar el resumen del informe diario (D-09).

Reglas (CLAUDE.md):
- Desactivado por defecto: solo se usa con NS_LLM_ENABLED=true y una clave.
- Solo recibe agregados anonimizados: nunca IP, MAC, nombres de host ni
  (salvo NS_LLM_INCLUDE_DOMAINS=true) dominios.
- Solo redacta texto: nunca decide ni cambia la clasificación de una alerta.
- Cualquier fallo devuelve None y el informe usa el resumen por plantilla.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping
from typing import Any

from app.core.config import Settings

logger = logging.getLogger(__name__)

# Claves de agregados que pueden salir del equipo. Todo lo demás se descarta.
_ALLOWED_KEYS = frozenset(
    {
        "date",
        "total_bytes",
        "internet_bytes",
        "local_bytes",
        "packets",
        "flows",
        "device_count",
        "new_devices",
        "alerts_by_severity",
        "alerts_by_classification",
        "alerts_by_rule",
        "top_protocols",
        "top_services",
        "peak_hour",
        "anomalies",
    }
)
_DOMAIN_KEYS = frozenset({"top_domains"})

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b")
_MAC = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")

_SYSTEM = (
    "Eres un analista de redes. Recibes métricas agregadas y anonimizadas del "
    "tráfico de un día en una red doméstica o de laboratorio. Escribe en español "
    "un resumen de 3 a 6 frases para una persona no experta: volumen, hechos "
    "destacados y qué conviene revisar. Usa solo los datos dados; no inventes "
    "cifras ni cambies la clasificación o la gravedad de las alertas. Responde "
    "solo con el texto del resumen, sin títulos ni listas."
)

_TIMEOUT_SECONDS = 120.0  # Gemini 3.8 Flash tardó 57 s en la prueba real


def _scrub(value: Any) -> Any:
    """Elimina direcciones IP y MAC de cualquier texto anidado."""
    if isinstance(value, str):
        value = _MAC.sub("[mac]", value)
        value = _IPV4.sub("[ip]", value)
        return _IPV6.sub("[ip]", value)
    if isinstance(value, Mapping):
        return {_scrub(str(k)): _scrub(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_scrub(v) for v in value]
    return value


def anonymize(aggregates: Mapping[str, Any], *, include_domains: bool) -> dict[str, Any]:
    """Filtra por lista blanca de claves y limpia identificadores residuales."""
    allowed = _ALLOWED_KEYS | (_DOMAIN_KEYS if include_domains else frozenset())
    kept = {k: v for k, v in aggregates.items() if k in allowed}
    return dict(_scrub(kept))


DEFAULT_MODELS = {"anthropic": "claude-opus-5-5", "gemini": "gemini-3.8-flash"}


def model_for(settings: Settings) -> str:
    return settings.llm_model or DEFAULT_MODELS[settings.llm_provider]


async def summarize_report(settings: Settings, aggregates: Mapping[str, Any]) -> str | None:
    """Pide al modelo un resumen en español; None si está desactivado o falla."""
    api_key = settings.llm_api_key
    if not settings.llm_enabled or api_key is None:
        return None
    payload = anonymize(aggregates, include_domains=settings.llm_include_domains)
    prompt = "Métricas del día (JSON):\n" + json.dumps(
        payload, ensure_ascii=False, sort_keys=True, default=str
    )
    model = model_for(settings)
    if settings.llm_provider == "gemini":
        text = await _gemini(api_key.get_secret_value(), model, prompt)
    else:
        text = await _anthropic(api_key.get_secret_value(), model, prompt)
    return text.strip() if text and text.strip() else None


def _fallback(reason: str) -> None:
    logger.warning("LLM: %s; se usa el resumen por plantilla", reason)


async def _anthropic(api_key: str, model: str, prompt: str) -> str | None:
    try:
        import anthropic  # dependencia opcional (extra "llm")
    except ImportError:
        _fallback("falta el paquete 'anthropic' (pip install -e .[llm])")
        return None

    client = anthropic.AsyncAnthropic(api_key=api_key, timeout=_TIMEOUT_SECONDS, max_retries=2)
    try:
        response = await client.beta.messages.create(
            model=model,
            max_tokens=4000,
            system=_SYSTEM,
            output_config={"effort": "low"},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            messages=[{"role": "user", "content": prompt}],
        )
    except anthropic.AuthenticationError:
        _fallback("clave de API no válida")
        return None
    except anthropic.RateLimitError:
        _fallback("límite de uso alcanzado")
        return None
    except anthropic.APIStatusError as exc:
        _fallback(f"error de la API ({exc.status_code})")
        return None
    except anthropic.APIConnectionError:
        _fallback("sin conexión o tiempo agotado")
        return None
    finally:
        await client.close()

    if response.stop_reason == "refusal":
        _fallback("el modelo declinó la petición")
        return None
    return "".join(block.text for block in response.content if block.type == "text")


async def _gemini(api_key: str, model: str, prompt: str) -> str | None:
    try:
        from google import genai  # dependencia opcional (extra "llm")
        from google.genai import errors, types
    except ImportError:
        _fallback("falta el paquete 'google-genai' (pip install -e .[llm])")
        return None

    client = genai.Client(
        api_key=api_key,
        http_options=types.HttpOptions(timeout=int(_TIMEOUT_SECONDS * 1000)),
    )
    try:
        response = await client.aio.models.generate_content(
            model=model,
            contents=prompt,
            config=types.GenerateContentConfig(
                system_instruction=_SYSTEM,
                max_output_tokens=4096,
            ),
        )
    except errors.ClientError as exc:
        reasons = {401: "clave de API no válida", 403: "clave sin permiso", 429: "cuota agotada"}
        _fallback(reasons.get(exc.code, f"error de la API ({exc.code})"))
        return None
    except errors.APIError as exc:
        _fallback(f"error del servicio ({exc.code})")
        return None
    except Exception as exc:  # red o tiempo agotado: nunca romper el informe
        _fallback(f"sin conexión o tiempo agotado ({type(exc).__name__})")
        return None
    finally:
        await client.aio.aclose()

    candidate = response.candidates[0] if response.candidates else None
    if candidate is None or candidate.finish_reason not in (types.FinishReason.STOP, None):
        reason = candidate.finish_reason if candidate else "sin respuesta"
        _fallback(f"respuesta incompleta o bloqueada ({reason})")
        return None
    return response.text
