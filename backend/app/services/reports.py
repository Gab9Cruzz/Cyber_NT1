"""Informe diario (Fase 9): agregados del día, resumen en español, JSON y PDF.

El resumen principal es una plantilla determinista (funciona sin conexión). Si el usuario
activó el LLM (D-09), se añade además un resumen redactado por la IA a partir de agregados
anonimizados; nunca sustituye a los datos ni cambia la clasificación de las alertas.
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path
from typing import Any

from fpdf import FPDF
from fpdf.fonts import FontFace
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analytics.queries import breakdown, series, totals
from app.core.config import Settings
from app.models.db import Alert, Device, Flow, Report
from app.services.explain import human_bytes
from app.services.export import latin1
from app.services.llm import model_for, summarize_report

logger = logging.getLogger(__name__)

KIND_DAILY = "daily"
SEVERITY_LABELS = {"low": "baja", "medium": "media", "high": "alta", "critical": "crítica"}
CLASSIFICATION_LABELS = {
    "normal": "Normal",
    "suspicious": "Sospechoso",
    "malicious": "Malicioso confirmado",
}


def day_bounds(day: date, settings: Settings) -> tuple[datetime, datetime]:
    """Medianoche a medianoche en la zona horaria configurada, expresado en UTC."""
    start = datetime.combine(day, time(0), tzinfo=settings.tz).astimezone(UTC)
    end = datetime.combine(day + timedelta(days=1), time(0), tzinfo=settings.tz).astimezone(UTC)
    return start, end


async def build_daily(session: AsyncSession, settings: Settings, day: date) -> dict[str, Any]:
    start, end = day_bounds(day, settings)
    total = await totals(session, start, end, "hour")
    hourly = await series(session, "hour", start, end, settings.tz)
    peak = max(hourly, key=lambda p: p["bytes"], default=None)

    alerts = (
        await session.scalars(
            select(Alert)
            .where(Alert.last_seen >= start, Alert.first_seen < end)
            .order_by(Alert.last_seen.desc())
        )
    ).all()
    new_devices = (
        await session.scalar(
            select(func.count()).where(Device.first_seen >= start, Device.first_seen < end)
        )
    ) or 0
    active_devices = (
        await session.scalar(
            select(func.count()).where(Device.last_seen >= start, Device.first_seen < end)
        )
    ) or 0
    flows = (
        await session.scalar(
            select(func.count()).where(Flow.first_seen >= start, Flow.first_seen < end)
        )
    ) or 0
    domains = (
        await session.execute(
            select(Flow.domain, func.count())
            .where(Flow.first_seen >= start, Flow.first_seen < end, Flow.domain.is_not(None))
            .group_by(Flow.domain)
            .order_by(func.count().desc())
            .limit(10)
        )
    ).all()

    def slim(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{"key": i["key"], "bytes": i["bytes"], "share": i["share"]} for i in items]

    return {
        "date": day.isoformat(),
        "timezone": settings.timezone,
        "period_start": start.isoformat(),
        "period_end": end.isoformat(),
        "total_bytes": total["total_bytes"],
        "upload_bytes": total["upload_bytes"],
        "download_bytes": total["download_bytes"],
        "internet_bytes": total["internet_bytes"],
        "local_bytes": total["local_bytes"],
        "packets": total["packets"],
        "flows": int(flows),
        "device_count": int(active_devices),
        "new_devices": int(new_devices),
        "peak_hour": (
            peak["start"].astimezone(settings.tz).strftime("%H:00")
            if peak and peak["bytes"] > 0
            else None
        ),
        "top_protocols": slim(await breakdown(session, "protocol", start, end, "hour", 6)),
        "top_services": slim(await breakdown(session, "service", start, end, "hour", 6)),
        "top_devices": [
            {
                "mac": i["key"],
                "name": i.get("hostname") or i.get("vendor"),
                "bytes": i["bytes"],
                "share": i["share"],
            }
            for i in await breakdown(session, "device", start, end, "hour", 5)
        ],
        "top_domains": [d for d, _ in domains],
        "alerts_by_severity": dict(Counter(a.severity for a in alerts)),
        "alerts_by_classification": dict(Counter(a.classification for a in alerts)),
        "alerts_by_rule": dict(Counter(a.rule_id for a in alerts)),
        "anomalies": [
            a.description for a in alerts if a.rule_id in ("baseline_anomaly", "volume_anomaly")
        ][:5],
        "alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity,
                "classification": a.classification,
                "status": a.status,
                "rule_id": a.rule_id,
                "last_seen": a.last_seen.isoformat(),
            }
            for a in alerts[:20]
        ],
    }


def template_summary(agg: dict[str, Any]) -> str:
    """Resumen determinista en español a partir de los agregados."""
    if agg["total_bytes"] == 0 and not agg["alerts"]:
        return (
            f"El {agg['date']} no se registró tráfico ni alertas. Si el equipo estuvo en uso, "
            "comprueba que el agente de captura y el worker estuvieran en marcha."
        )
    parts = [
        f"El {agg['date']} se registraron {human_bytes(agg['total_bytes'])} de tráfico "
        f"({human_bytes(agg['upload_bytes'])} de subida y {human_bytes(agg['download_bytes'])} "
        f"de bajada) en {agg['flows']} conexiones de {agg['device_count']} dispositivo(s)."
    ]
    if agg["internet_bytes"]:
        parts.append(
            f"De ese total, {human_bytes(agg['internet_bytes'])} fueron hacia o desde Internet."
        )
    if agg["peak_hour"]:
        parts.append(f"La hora de mayor consumo fue las {agg['peak_hour']}.")
    if agg["top_services"]:
        top = agg["top_services"][0]
        parts.append(f"El servicio más usado fue {top['key']} ({top['share']:.0%} del tráfico).")
    if agg["new_devices"]:
        parts.append(f"Aparecieron {agg['new_devices']} dispositivo(s) nuevo(s) en la red.")
    total_alerts = sum(agg["alerts_by_severity"].values())
    if total_alerts:
        malicious = agg["alerts_by_classification"].get("malicious", 0)
        severities = ", ".join(
            f"{n} de severidad {SEVERITY_LABELS.get(s, s)}"
            for s, n in sorted(
                agg["alerts_by_severity"].items(),
                key=lambda kv: (
                    list(SEVERITY_LABELS).index(kv[0]) if kv[0] in SEVERITY_LABELS else 0
                ),
                reverse=True,
            )
        )
        parts.append(f"Hubo {total_alerts} alerta(s): {severities}.")
        if malicious:
            parts.append(
                f"{malicious} se clasificó como amenaza confirmada: revísala en la sección de "
                "alertas cuanto antes."
            )
    else:
        parts.append("No se generó ninguna alerta de seguridad.")
    return " ".join(parts)


# ---------------------------------------------------------------- ficheros


def _report_paths(settings: Settings, day: date) -> tuple[Path, Path]:
    folder = settings.reports_dir / KIND_DAILY
    folder.mkdir(parents=True, exist_ok=True)
    return folder / f"{day.isoformat()}.json", folder / f"{day.isoformat()}.pdf"


def render_pdf(content: dict[str, Any]) -> bytes:
    agg = content["aggregates"]
    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    width = pdf.epw

    def heading(text: str) -> None:
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 7, latin1(text), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 10)

    def table(headers: list[str], rows: list[list[str]]) -> None:
        if not rows:
            pdf.cell(0, 6, "Sin datos.", new_x="LMARGIN", new_y="NEXT")
            return
        pdf.set_font("Helvetica", "", 9)
        with pdf.table(
            headings_style=FontFace(emphasis="BOLD", fill_color=(225, 230, 238)),
            line_height=5,
            text_align="LEFT",
        ) as t:
            t.row([latin1(h) for h in headers])
            for row in rows:
                t.row([latin1(c) for c in row])
        pdf.set_font("Helvetica", "", 10)

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(
        0, 9, latin1(f"NetSentinel - Informe diario {agg['date']}"), new_x="LMARGIN", new_y="NEXT"
    )
    pdf.set_font("Helvetica", "", 9)
    pdf.cell(
        0,
        5,
        latin1(f"Zona horaria: {agg['timezone']} - generado {content['generated_at'][:16]} UTC"),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    heading("Resumen")
    pdf.multi_cell(width, 5, latin1(content["summary"]), new_x="LMARGIN", new_y="NEXT")
    if content.get("ai_summary"):
        heading("Resumen redactado por IA")
        pdf.set_font("Helvetica", "I", 9)
        pdf.multi_cell(
            width,
            5,
            latin1(
                f"Generado por {content['ai_model']} a partir de agregados anonimizados; "
                "los datos de las tablas son la referencia."
            ),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.set_font("Helvetica", "", 10)
        pdf.multi_cell(width, 5, latin1(content["ai_summary"]), new_x="LMARGIN", new_y="NEXT")

    heading("Consumo")
    table(
        ["Total", "Subida", "Bajada", "Internet", "Red local", "Conexiones"],
        [
            [
                human_bytes(agg["total_bytes"]),
                human_bytes(agg["upload_bytes"]),
                human_bytes(agg["download_bytes"]),
                human_bytes(agg["internet_bytes"]),
                human_bytes(agg["local_bytes"]),
                str(agg["flows"]),
            ]
        ],
    )
    heading("Protocolos y servicios")
    table(
        ["Protocolo", "Bytes", "Cuota"],
        [[p["key"], human_bytes(p["bytes"]), f"{p['share']:.0%}"] for p in agg["top_protocols"]],
    )
    pdf.ln(2)
    table(
        ["Servicio", "Bytes", "Cuota"],
        [[s["key"], human_bytes(s["bytes"]), f"{s['share']:.0%}"] for s in agg["top_services"]],
    )
    heading("Dispositivos con más tráfico")
    table(
        ["MAC", "Nombre", "Bytes", "Cuota"],
        [
            [d["mac"], d["name"] or "-", human_bytes(d["bytes"]), f"{d['share']:.0%}"]
            for d in agg["top_devices"]
        ],
    )
    heading("Alertas")
    table(
        ["Severidad", "Clasificación", "Estado", "Título"],
        [
            [
                SEVERITY_LABELS.get(a["severity"], a["severity"]),
                CLASSIFICATION_LABELS.get(a["classification"], a["classification"]),
                a["status"],
                a["title"][:90],
            ]
            for a in agg["alerts"]
        ],
    )
    return bytes(pdf.output())


async def generate_daily_report(
    session: AsyncSession, settings: Settings, day: date, *, use_llm: bool = True
) -> Report:
    """Genera (o regenera) el informe de `day` y lo registra en la tabla de informes."""
    aggregates = await build_daily(session, settings, day)
    summary = template_summary(aggregates)
    has_activity = aggregates["total_bytes"] > 0 or bool(aggregates["alerts"])
    ai_summary = await summarize_report(settings, aggregates) if use_llm and has_activity else None
    now = datetime.now(UTC)
    content = {
        "kind": KIND_DAILY,
        "generated_at": now.isoformat(),
        "summary": summary,
        "ai_summary": ai_summary,
        "ai_model": model_for(settings) if ai_summary else None,
        "aggregates": aggregates,
    }
    json_path, pdf_path = _report_paths(settings, day)
    json_path.write_text(json.dumps(content, ensure_ascii=False, indent=2), encoding="utf-8")
    pdf_path.write_bytes(render_pdf(content))

    start, end = day_bounds(day, settings)
    report = await session.scalar(
        select(Report).where(Report.kind == KIND_DAILY, Report.period_start == start)
    )
    if report is None:
        report = Report(kind=KIND_DAILY, period_start=start, period_end=end)
        session.add(report)
    report.period_end = end
    report.created_at = now
    report.json_path = str(json_path)
    report.pdf_path = str(pdf_path)
    report.summary = {
        "date": aggregates["date"],
        "text": summary,
        "ai_text": ai_summary,
        "total_bytes": aggregates["total_bytes"],
        "alerts": sum(aggregates["alerts_by_severity"].values()),
        "malicious": aggregates["alerts_by_classification"].get("malicious", 0),
    }
    await session.flush()
    logger.info("Informe diario %s generado en %s", aggregates["date"], pdf_path)
    return report


async def report_exists(session: AsyncSession, settings: Settings, day: date) -> bool:
    start, _ = day_bounds(day, settings)
    found = await session.scalar(
        select(Report.id).where(Report.kind == KIND_DAILY, Report.period_start == start)
    )
    return found is not None
