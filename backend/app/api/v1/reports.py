"""Informes diarios: listado, contenido, descarga y generación bajo demanda (Fase 9)."""

from __future__ import annotations

import datetime as dt
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select

from app.api.deps import PageDep, SessionDep, SettingsDep, UserDep
from app.api.schemas import Paginated
from app.core.config import Settings
from app.models.db import Report
from app.services.reports import generate_daily_report

router = APIRouter(tags=["reports"])


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    kind: str
    period_start: datetime
    period_end: datetime
    created_at: datetime
    summary: dict[str, Any]
    has_pdf: bool = False
    has_json: bool = False


class GenerateRequest(BaseModel):
    date: dt.date | None = None  # por defecto, ayer (zona horaria configurada)


def _inside(path_text: str | None, settings: Settings) -> Path | None:
    """Ruta del fichero solo si existe y está dentro de la carpeta de informes."""
    if not path_text:
        return None
    path = Path(path_text).resolve()
    if not path.is_relative_to(settings.reports_dir.resolve()) or not path.is_file():
        return None
    return path


def _out(report: Report, settings: Settings) -> ReportOut:
    out = ReportOut.model_validate(report)
    out.has_pdf = _inside(report.pdf_path, settings) is not None
    out.has_json = _inside(report.json_path, settings) is not None
    return out


async def _get(session: SessionDep, report_id: int) -> Report:
    report = await session.get(Report, report_id)
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Informe no encontrado")
    return report


@router.get("/reports")
async def list_reports(
    _: UserDep, session: SessionDep, settings: SettingsDep, page: PageDep
) -> Paginated[ReportOut]:
    total = await session.scalar(select(func.count()).select_from(Report))
    rows = (
        await session.scalars(
            select(Report)
            .order_by(Report.period_start.desc(), Report.id.desc())
            .offset(page.offset)
            .limit(page.page_size)
        )
    ).all()
    return Paginated[ReportOut](
        items=[_out(r, settings) for r in rows],
        total=int(total or 0),
        page=page.page,
        page_size=page.page_size,
    )


@router.get("/reports/{report_id}")
async def get_report(
    report_id: int, _: UserDep, session: SessionDep, settings: SettingsDep
) -> dict[str, Any]:
    """Contenido completo del informe (agregados, resumen y, si existe, resumen de la IA)."""
    report = await _get(session, report_id)
    path = _inside(report.json_path, settings)
    content: dict[str, Any] = (
        json.loads(path.read_text(encoding="utf-8")) if path else {"summary": report.summary}
    )
    return {"report": _out(report, settings).model_dump(mode="json"), "content": content}


@router.get("/reports/{report_id}/download", response_model=None)
async def download_report(
    report_id: int,
    _: UserDep,
    session: SessionDep,
    settings: SettingsDep,
    format_: Annotated[Literal["pdf", "json"], Query(alias="format")] = "pdf",
) -> FileResponse:
    report = await _get(session, report_id)
    path = _inside(report.pdf_path if format_ == "pdf" else report.json_path, settings)
    if path is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "El fichero del informe no está disponible")
    media = "application/pdf" if format_ == "pdf" else "application/json"
    return FileResponse(
        path,
        media_type=media,
        filename=f"netsentinel-informe-{path.stem}.{format_}",
        headers={"Cache-Control": "no-store"},
    )


@router.post("/reports/generate", status_code=status.HTTP_201_CREATED)
async def generate_report(
    body: GenerateRequest, _: UserDep, session: SessionDep, settings: SettingsDep
) -> ReportOut:
    """Genera (o regenera) el informe de un día; por defecto, el de ayer."""
    today = datetime.now(settings.tz).date()
    day = body.date or today - timedelta(days=1)
    if day > today:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "La fecha no puede ser futura")
    report = await generate_daily_report(session, settings, day)
    await session.commit()
    return _out(report, settings)
