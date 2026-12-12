"""Modelos ORM (SQLAlchemy 2). Solo metadatos y agregados: nunca paquetes ni payloads (D-07).

Los tipos son portables (PostgreSQL en producción, SQLite en pruebas y modo sin Docker, D-16):
las IP se guardan como texto y los campos estructurados como JSON (JSONB en PostgreSQL).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    DateTime,
    Float,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator

NAMING = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

JsonType = JSON().with_variant(JSONB(), "postgresql")
BigId = BigInteger().with_variant(Integer(), "sqlite")  # SQLite solo autoincrementa INTEGER


class UtcDateTime(TypeDecorator[datetime]):
    """Fecha con zona horaria; SQLite la devuelve sin zona y aquí se marca como UTC."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("Las fechas deben llevar zona horaria (UTC)")
        return value

    def process_result_value(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value


def utc(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, tz=UTC)


def now_utc() -> datetime:
    return datetime.now(tz=UTC)


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING)


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(BigId, primary_key=True)
    mac: Mapped[str] = mapped_column(String(17), unique=True)
    ips: Mapped[list[str]] = mapped_column(JsonType, default=list)
    hostname: Mapped[str | None] = mapped_column(String(253))
    vendor: Mapped[str | None] = mapped_column(String(200))
    is_local_host: Mapped[bool] = mapped_column(default=False)
    first_seen: Mapped[datetime] = mapped_column(UtcDateTime)
    last_seen: Mapped[datetime] = mapped_column(UtcDateTime, index=True)
    packets_sent: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_sent: Mapped[int] = mapped_column(BigInteger, default=0)
    packets_received: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_received: Mapped[int] = mapped_column(BigInteger, default=0)
    visibility_scope: Mapped[str] = mapped_column(String(20), default="host_local")


class Flow(Base):
    __tablename__ = "flows"
    __table_args__ = (
        Index("ix_flows_src_ip_first_seen", "src_ip", "first_seen"),
        Index("ix_flows_dst_ip_first_seen", "dst_ip", "first_seen"),
    )

    id: Mapped[int] = mapped_column(BigId, primary_key=True)
    protocol: Mapped[str] = mapped_column(String(10))
    src_ip: Mapped[str] = mapped_column(String(45))
    src_port: Mapped[int] = mapped_column(Integer)
    dst_ip: Mapped[str] = mapped_column(String(45))
    dst_port: Mapped[int] = mapped_column(Integer)
    src_mac: Mapped[str | None] = mapped_column(String(17))
    dst_mac: Mapped[str | None] = mapped_column(String(17))
    device_mac: Mapped[str | None] = mapped_column(String(17), index=True)
    service: Mapped[str] = mapped_column(String(40), index=True)
    domain: Mapped[str | None] = mapped_column(String(253))
    traffic_scope: Mapped[str] = mapped_column(String(10))
    direction: Mapped[str] = mapped_column(String(10))
    first_seen: Mapped[datetime] = mapped_column(UtcDateTime, index=True)
    last_seen: Mapped[datetime] = mapped_column(UtcDateTime)
    packets_out: Mapped[int] = mapped_column(BigInteger)
    bytes_out: Mapped[int] = mapped_column(BigInteger)
    packets_in: Mapped[int] = mapped_column(BigInteger)
    bytes_in: Mapped[int] = mapped_column(BigInteger)
    tcp_flags: Mapped[str | None] = mapped_column(String(12))
    iface: Mapped[str | None] = mapped_column(String(200))
    capture_scope: Mapped[str] = mapped_column(String(20))


class TrafficStat(Base):
    """Contadores agregados por intervalo (minuto, hora o día) y dimensiones (Fases 4 y 8)."""

    __tablename__ = "traffic_stats"
    __table_args__ = (
        UniqueConstraint(
            "granularity",
            "bucket_start",
            "device_mac",
            "ip",
            "protocol",
            "service",
            "direction",
            "traffic_scope",
            name="uq_traffic_stats_bucket",
        ),
        Index("ix_traffic_stats_granularity_bucket", "granularity", "bucket_start"),
    )

    id: Mapped[int] = mapped_column(BigId, primary_key=True)
    granularity: Mapped[str] = mapped_column(String(6))  # minute | hour | day
    bucket_start: Mapped[datetime] = mapped_column(UtcDateTime)
    # Cadena vacía = "sin valor": así la restricción única funciona igual en PG y SQLite.
    device_mac: Mapped[str] = mapped_column(String(17), default="")
    ip: Mapped[str] = mapped_column(String(45), default="")
    protocol: Mapped[str] = mapped_column(String(10))
    service: Mapped[str] = mapped_column(String(40))
    direction: Mapped[str] = mapped_column(String(10))
    traffic_scope: Mapped[str] = mapped_column(String(10))
    packets: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes: Mapped[int] = mapped_column(BigInteger, default=0)


class Alert(Base):
    """Alerta de seguridad con su evidencia (Fase 5). Estados: open, acknowledged, resolved,
    false_positive."""

    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_status_last_seen", "status", "last_seen"),)

    id: Mapped[int] = mapped_column(BigId, primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(40), index=True)
    title: Mapped[str] = mapped_column(String(300))
    behavior: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text)
    reason: Mapped[str] = mapped_column(Text)
    classification: Mapped[str] = mapped_column(String(12), index=True)
    severity: Mapped[str] = mapped_column(String(10))
    confidence: Mapped[float] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String(16), default="open")
    first_seen: Mapped[datetime] = mapped_column(UtcDateTime)
    last_seen: Mapped[datetime] = mapped_column(UtcDateTime)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, default=now_utc, onupdate=now_utc)
    src_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    dst_ip: Mapped[str | None] = mapped_column(String(45))
    dst_port: Mapped[int | None] = mapped_column(Integer)
    device_mac: Mapped[str | None] = mapped_column(String(17), index=True)
    domain: Mapped[str | None] = mapped_column(String(253))
    evidence: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    dedup_key: Mapped[str] = mapped_column(String(300), index=True)
    count: Mapped[int] = mapped_column(Integer, default=1)
    notes: Mapped[str | None] = mapped_column(Text)


class User(Base):
    """Usuario de la API (D-08). La contraseña se guarda solo como hash argon2."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(BigId, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    must_change_password: Mapped[bool] = mapped_column(default=False)
    # Se incrementa al cambiar la contraseña: invalida todos los tokens anteriores.
    token_version: Mapped[int] = mapped_column(default=0, server_default="0")
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=now_utc)
    last_login: Mapped[datetime | None] = mapped_column(UtcDateTime)


class AppSetting(Base):
    """Ajustes modificables desde el dashboard (retención, etc.). Valor en JSON."""

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[Any] = mapped_column(JsonType)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, default=now_utc, onupdate=now_utc)


class Report(Base):
    """Informe generado (diario u otro periodo) con su resumen y archivos (Fase 9)."""

    __tablename__ = "reports"
    __table_args__ = (UniqueConstraint("kind", "period_start", name="uq_reports_kind_period"),)

    id: Mapped[int] = mapped_column(BigId, primary_key=True)
    kind: Mapped[str] = mapped_column(String(20))
    period_start: Mapped[datetime] = mapped_column(UtcDateTime, index=True)
    period_end: Mapped[datetime] = mapped_column(UtcDateTime)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=now_utc)
    summary: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    pdf_path: Mapped[str | None] = mapped_column(String(500))
    json_path: Mapped[str | None] = mapped_column(String(500))


class Baseline(Base):
    """Línea base estadística por dispositivo y métrica (media y varianza móviles, Fase 9)."""

    __tablename__ = "baselines"

    device_mac: Mapped[str] = mapped_column(String(17), primary_key=True)
    metric: Mapped[str] = mapped_column(String(40), primary_key=True)
    mean: Mapped[float] = mapped_column(Float, default=0.0)
    variance: Mapped[float] = mapped_column(Float, default=0.0)
    samples: Mapped[int] = mapped_column(Integer, default=0)
    last_bucket: Mapped[datetime | None] = mapped_column(UtcDateTime)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, default=now_utc, onupdate=now_utc)
