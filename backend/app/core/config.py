"""Configuración central leída de variables de entorno con prefijo NS_ (y de .env en la raíz)."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

# app/core/config.py -> parents[3] es la raíz del repositorio, donde vive .env
REPO_ROOT = Path(__file__).resolve().parents[3]

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]


class Settings(BaseSettings):
    """Ajustes de NetSentinel. Los valores por defecto son los seguros."""

    model_config = SettingsConfigDict(
        env_prefix="NS_",
        env_file=REPO_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",  # .env también contiene variables de docker-compose
    )

    # La API solo escucha en loopback salvo configuración explícita (D-08).
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    log_level: LogLevel = "INFO"
    # Ningún dato sale del equipo hacia un LLM salvo activación explícita (D-09).
    llm_enabled: bool = False


@lru_cache
def get_settings() -> Settings:
    """Devuelve la configuración del proceso (se lee una sola vez)."""
    return Settings()
