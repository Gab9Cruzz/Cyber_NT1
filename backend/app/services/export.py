"""Exportación de flujos, alertas, dispositivos y estadísticas a CSV, JSON y PDF (Fase 8).

Solo se exportan metadatos (los mismos que ya muestra la API), nunca contenido de paquetes.
- CSV: protegido contra inyección de fórmulas (un dominio capturado de la red podría empezar
  por "=" y ejecutarse al abrirlo en una hoja de cálculo).
- PDF: fpdf2 con fuentes estándar (latin-1); los caracteres fuera de rango se sustituyen.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from typing import Any, Literal

from fpdf import FPDF

Dataset = Literal["flows", "alerts", "devices", "stats"]
ExportFormat = Literal["csv", "json", "pdf"]

MAX_ROWS = 100_000
MAX_PDF_ROWS = 1_000

# (campo, cabecera) por conjunto de datos, en el orden de las columnas.
COLUMNS: dict[Dataset, list[tuple[str, str]]] = {
    "flows": [
        ("first_seen", "Inicio"),
        ("last_seen", "Fin"),
        ("protocol", "Protocolo"),
        ("src_ip", "IP origen"),
        ("src_port", "Puerto origen"),
        ("dst_ip", "IP destino"),
        ("dst_port", "Puerto destino"),
        ("service", "Servicio"),
        ("domain", "Dominio"),
        ("direction", "Dirección"),
        ("traffic_scope", "Alcance"),
        ("device_mac", "Dispositivo"),
        ("bytes_out", "Bytes enviados"),
        ("bytes_in", "Bytes recibidos"),
        ("packets_out", "Paquetes enviados"),
        ("packets_in", "Paquetes recibidos"),
    ],
    "alerts": [
        ("id", "ID"),
        ("first_seen", "Primera vez"),
        ("last_seen", "Última vez"),
        ("severity", "Severidad"),
        ("classification", "Clasificación"),
        ("status", "Estado"),
        ("rule_id", "Regla"),
        ("title", "Título"),
        ("src_ip", "IP origen"),
        ("dst_ip", "IP destino"),
        ("dst_port", "Puerto"),
        ("domain", "Dominio"),
        ("device_mac", "Dispositivo"),
        ("count", "Eventos"),
        ("confidence", "Confianza"),
        ("description", "Descripción"),
        ("reason", "Motivo"),
    ],
    "devices": [
        ("mac", "MAC"),
        ("ips", "IP"),
        ("hostname", "Nombre"),
        ("vendor", "Fabricante"),
        ("is_local_host", "Este equipo"),
        ("first_seen", "Primera vez"),
        ("last_seen", "Última vez"),
        ("bytes_sent", "Bytes enviados"),
        ("bytes_received", "Bytes recibidos"),
        ("packets_sent", "Paquetes enviados"),
        ("packets_received", "Paquetes recibidos"),
    ],
    "stats": [
        ("bucket_start", "Inicio"),
        ("granularity", "Granularidad"),
        ("device_mac", "Dispositivo"),
        ("ip", "IP remota"),
        ("protocol", "Protocolo"),
        ("service", "Servicio"),
        ("direction", "Dirección"),
        ("traffic_scope", "Alcance"),
        ("bytes", "Bytes"),
        ("packets", "Paquetes"),
    ],
}

# Columnas que caben en una página A4 apaisada (el PDF es un resumen legible).
PDF_COLUMNS: dict[Dataset, list[str]] = {
    "flows": [
        "first_seen",
        "protocol",
        "src_ip",
        "dst_ip",
        "dst_port",
        "service",
        "bytes_out",
        "bytes_in",
    ],
    "alerts": ["last_seen", "severity", "classification", "status", "rule_id", "title"],
    "devices": ["mac", "ips", "hostname", "vendor", "last_seen", "bytes_sent", "bytes_received"],
    "stats": ["bucket_start", "device_mac", "protocol", "service", "direction", "bytes"],
}

TITLES: dict[Dataset, str] = {
    "flows": "Historial de conexiones",
    "alerts": "Alertas de seguridad",
    "devices": "Dispositivos",
    "stats": "Estadísticas de tráfico",
}

MEDIA_TYPES: dict[ExportFormat, str] = {
    "csv": "text/csv; charset=utf-8",
    "json": "application/json",
    "pdf": "application/pdf",
}

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def plain(value: Any) -> Any:
    """Valor serializable: fechas ISO 8601 y listas tal cual."""
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, list | tuple):
        value = " ".join(str(v) for v in value)
    text = str(value)
    if text.startswith(_FORMULA_PREFIXES) and not _is_number(text):
        return "'" + text  # neutraliza fórmulas en Excel/LibreOffice
    return text


def _is_number(text: str) -> bool:
    try:
        float(text)
    except ValueError:
        return False
    return True


def row_dict(obj: Any, columns: Sequence[tuple[str, str]]) -> dict[str, Any]:
    if isinstance(obj, Mapping):
        return {field: obj.get(field) for field, _ in columns}
    return {field: getattr(obj, field, None) for field, _ in columns}


def to_csv(dataset: Dataset, rows: Iterable[Mapping[str, Any]]) -> bytes:
    columns = COLUMNS[dataset]
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow([header for _, header in columns])
    for row in rows:
        writer.writerow([csv_cell(row.get(field)) for field, _ in columns])
    # BOM UTF-8: Excel reconoce los acentos al abrirlo con doble clic.
    return ("﻿" + buffer.getvalue()).encode("utf-8")


def to_json(dataset: Dataset, rows: Sequence[Mapping[str, Any]], meta: Mapping[str, Any]) -> bytes:
    payload = {
        "dataset": dataset,
        **{k: plain(v) for k, v in meta.items()},
        "count": len(rows),
        "items": [{k: plain(v) for k, v in row.items()} for row in rows],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")


def latin1(text: str) -> str:
    """Las fuentes estándar del PDF son latin-1: sustituye lo que no cabe."""
    replacements = {
        "→": "->",
        "—": "-",
        "\u2013": "-",  # guion medio
        "…": "...",
        "«": '"',
        "»": '"',
        "≥": ">=",
        "≤": "<=",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    return text.encode("latin-1", "replace").decode("latin-1")


def _pdf_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M")
    if isinstance(value, list | tuple):
        return ", ".join(str(v) for v in value)
    if isinstance(value, float):
        return f"{value:.2f}"
    return str(value)


def to_pdf(dataset: Dataset, rows: Sequence[Mapping[str, Any]], meta: Mapping[str, Any]) -> bytes:
    headers = dict(COLUMNS[dataset])
    fields = PDF_COLUMNS[dataset]
    shown = rows[:MAX_PDF_ROWS]

    pdf = FPDF(orientation="L", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=12)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 8, latin1(f"NetSentinel - {TITLES[dataset]}"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    period = f"Periodo: {_pdf_text(meta.get('start'))} a {_pdf_text(meta.get('end'))} (UTC)"
    if meta.get("start") is None:
        period = "Todos los registros"
    pdf.cell(0, 5, latin1(period), new_x="LMARGIN", new_y="NEXT")
    generated = f"Generado: {_pdf_text(meta.get('generated_at'))} UTC - {len(rows)} registro(s)"
    if len(rows) > len(shown):
        generated += f"; se muestran los {len(shown)} primeros (use CSV o JSON para el total)"
    pdf.cell(0, 5, latin1(generated), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    pdf.set_font("Helvetica", "", 7)
    with pdf.table(
        headings_style=_heading_style(),
        line_height=4,
        text_align="LEFT",
        first_row_as_headings=True,
    ) as table:
        table.row([latin1(headers[f]) for f in fields])
        for row in shown:
            table.row([latin1(_pdf_text(row.get(f)))[:120] for f in fields])
    if not shown:
        pdf.ln(2)
        pdf.cell(0, 5, "Sin registros en este periodo.")
    return bytes(pdf.output())


def _heading_style() -> Any:
    from fpdf.fonts import FontFace

    return FontFace(emphasis="BOLD", fill_color=(225, 230, 238))


def render(
    dataset: Dataset, fmt: ExportFormat, rows: Sequence[Mapping[str, Any]], meta: Mapping[str, Any]
) -> bytes:
    if fmt == "csv":
        return to_csv(dataset, rows)
    if fmt == "json":
        return to_json(dataset, rows, meta)
    return to_pdf(dataset, rows, meta)
