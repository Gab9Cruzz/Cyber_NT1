"""Ajustes editables desde el dashboard, guardados en la tabla `app_settings` (Fase 8)."""

from __future__ import annotations

from typing import Any, Self

from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analytics.queries import Retention
from app.models.db import AppSetting


class AppSettings(BaseModel):
    """Valores por defecto y límites. Cada retención se mide en días."""

    retention_minute_days: int = Field(7, ge=1, le=90, description="Detalle por minuto")
    retention_hour_days: int = Field(90, ge=1, le=730, description="Resúmenes por hora")
    retention_day_days: int = Field(730, ge=1, le=3650, description="Resúmenes por día")
    retention_flows_days: int = Field(30, ge=1, le=365, description="Historial de conexiones")
    retention_alerts_days: int = Field(365, ge=7, le=3650, description="Alertas cerradas")
    retention_reports_days: int = Field(365, ge=7, le=3650, description="Informes generados")
    daily_report_enabled: bool = True
    daily_report_hour: int = Field(1, ge=0, le=23, description="Hora local de generación")

    @model_validator(mode="after")
    def _coherent(self) -> Self:
        if not (self.retention_minute_days <= self.retention_hour_days <= self.retention_day_days):
            raise ValueError(
                "La retención debe cumplir: minutos <= horas <= días (los resúmenes más "
                "gruesos no pueden desaparecer antes que el detalle)."
            )
        return self


async def load_settings(session: AsyncSession) -> AppSettings:
    rows = (await session.scalars(select(AppSetting))).all()
    stored = {row.key: row.value for row in rows if row.key in AppSettings.model_fields}
    return AppSettings(**stored)


async def save_settings(session: AsyncSession, updates: dict[str, Any]) -> AppSettings:
    current = await load_settings(session)
    merged = AppSettings(**(current.model_dump() | updates))  # valida antes de guardar
    existing = {row.key: row for row in (await session.scalars(select(AppSetting))).all()}
    for key, value in merged.model_dump().items():
        row = existing.get(key)
        if row is None:
            session.add(AppSetting(key=key, value=value))
        elif row.value != value:
            row.value = value
    await session.commit()
    return merged


async def retention_for_queries(session: AsyncSession) -> Retention:
    settings = await load_settings(session)
    return Retention(
        minute_days=settings.retention_minute_days, hour_days=settings.retention_hour_days
    )
