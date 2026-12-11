"""Configuración central leída de variables de entorno con prefijo NS_ (y de .env en la raíz)."""

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import quote
from zoneinfo import ZoneInfo

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

# app/core/config.py -> parents[3] es la raíz del repositorio, donde vive .env
REPO_ROOT = Path(__file__).resolve().parents[3]

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]

EVENTS_STREAM = "ns:events:v1"
LIVE_CHANNEL = "ns:live:v1"
LIVE_LAST_KEY = "ns:live:last"
AGENT_STATUS_KEY = "ns:agent:status"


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
    # Valores aceptados en la cabecera Host (sin puerto): frena el DNS rebinding contra la API
    # local. Si expones la API (api_host distinto de loopback), añade aquí su nombre o IP.
    allowed_hosts: list[str] = ["127.0.0.1", "localhost"]
    log_level: LogLevel = "INFO"
    # Ningún dato sale del equipo hacia un LLM salvo activación explícita (D-09).
    llm_enabled: bool = False
    llm_provider: Literal["anthropic", "gemini"] = "anthropic"
    llm_api_key: SecretStr | None = None
    # Vacío = modelo por defecto del proveedor (app.services.llm.DEFAULT_MODELS).
    llm_model: str = ""
    llm_include_domains: bool = False

    # --- Infraestructura (docker-compose publica en 127.0.0.1) ---
    postgres_user: str = "netsentinel"
    postgres_password: SecretStr = SecretStr("")
    postgres_db: str = "netsentinel"
    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5432
    # Si se define, sustituye a la URL construida con postgres_* (p. ej. sqlite+aiosqlite:///...).
    database_url: str | None = None

    redis_password: SecretStr = SecretStr("")
    redis_host: str = "127.0.0.1"
    redis_port: int = 6379
    redis_url_override: str | None = None
    # Tope aproximado del stream de eventos (XADD MAXLEN ~), para acotar memoria de Redis.
    events_stream_maxlen: int = 200_000

    # --- Captura (D-01, D-04) ---
    capture_interface: str | None = None
    capture_bpf: str = ""
    # IPs adicionales que se consideran "este equipo" (además de las de la interfaz).
    capture_local_ips: list[str] = []

    # --- Autenticación (D-08) ---
    # Secreto para firmar JWT. Si está vacío se genera uno y se guarda en config/jwt_secret.
    jwt_secret: SecretStr = SecretStr("")
    jwt_ttl_minutes: int = 60
    admin_username: str = "admin"
    # Contraseña inicial del administrador; si está vacía se genera y se muestra una vez.
    admin_password: SecretStr = SecretStr("")

    # Zona horaria IANA para cortar días, semanas y meses (las horas y minutos van en UTC).
    timezone: str = "UTC"

    # --- Rutas ---
    reports_dir: Path = REPO_ROOT / "reports"
    config_dir: Path = REPO_ROOT / "config"
    # Web compilada (`npm run build`). Si existe, la API la sirve en la misma dirección.
    frontend_dir: Path = REPO_ROOT / "frontend" / "dist"

    @property
    def tz(self) -> ZoneInfo:
        return ZoneInfo(self.timezone)

    @property
    def sqlalchemy_url(self) -> str:
        if self.database_url:
            return self.database_url
        password = quote(self.postgres_password.get_secret_value(), safe="")
        return (
            f"postgresql+asyncpg://{quote(self.postgres_user, safe='')}:{password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def redis_url(self) -> str:
        if self.redis_url_override:
            return self.redis_url_override
        password = quote(self.redis_password.get_secret_value(), safe="")
        auth = f":{password}@" if password else ""
        return f"redis://{auth}{self.redis_host}:{self.redis_port}/0"


@lru_cache
def get_settings() -> Settings:
    """Devuelve la configuración del proceso (se lee una sola vez)."""
    return Settings()
