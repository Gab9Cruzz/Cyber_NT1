"""Persistencia de la salida del pipeline (dispositivos, flujos y estadísticas)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from typing import Any, cast
from zoneinfo import ZoneInfo

from sqlalchemy import Table, insert, select
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.ext.asyncio import AsyncSession

from app.analytics.aggregator import StatRow
from app.analytics.timebuckets import floor_day, floor_hour, floor_minute
from app.analyzers.devices import DeviceState
from app.analyzers.flows import Flow
from app.models.db import Device, TrafficStat, utc
from app.models.db import Flow as FlowRow
from app.worker.pipeline import flow_device_mac

UTC_ZONE = ZoneInfo("UTC")


def dialect_insert(session: AsyncSession, table: Any) -> Any:
    """`INSERT ... ON CONFLICT` del dialecto en uso (PostgreSQL o SQLite)."""
    name = session.get_bind().dialect.name
    if name == "postgresql":
        return postgresql.insert(table)
    if name == "sqlite":
        return sqlite.insert(table)
    raise RuntimeError(f"Dialecto no soportado: {name}")


async def upsert_devices(session: AsyncSession, devices: Sequence[DeviceState]) -> None:
    if not devices:
        return
    macs = [d.mac for d in devices]
    existing = {
        row.mac: row for row in (await session.scalars(select(Device).where(Device.mac.in_(macs))))
    }
    for state in devices:
        row = existing.get(state.mac)
        if row is None:
            row = Device(
                mac=state.mac,
                ips=[],
                first_seen=utc(state.first_seen),
                last_seen=utc(state.last_seen),
                packets_sent=0,
                bytes_sent=0,
                packets_received=0,
                bytes_received=0,
                is_local_host=False,
            )
            session.add(row)
        row.ips = sorted(set(row.ips or []) | state.ips)
        row.hostname = state.hostname or row.hostname
        row.vendor = state.vendor or row.vendor
        row.is_local_host = row.is_local_host or state.is_local_host
        row.first_seen = min(row.first_seen, utc(state.first_seen))
        row.last_seen = max(row.last_seen, utc(state.last_seen))
        row.packets_sent += state.packets_sent
        row.bytes_sent += state.bytes_sent
        row.packets_received += state.packets_received
        row.bytes_received += state.bytes_received


def flow_row(flow: Flow) -> dict[str, Any]:
    return {
        "protocol": flow.protocol,
        "src_ip": flow.src_ip,
        "src_port": flow.src_port,
        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,
        "src_mac": flow.src_mac,
        "dst_mac": flow.dst_mac,
        "device_mac": flow_device_mac(flow),
        "service": flow.service[:40],
        "domain": flow.domain[:253] if flow.domain else None,
        "traffic_scope": flow.scope,
        "direction": flow.direction,
        "first_seen": utc(flow.first_seen),
        "last_seen": utc(flow.last_seen),
        "packets_out": flow.packets_out,
        "bytes_out": flow.bytes_out,
        "packets_in": flow.packets_in,
        "bytes_in": flow.bytes_in,
        "tcp_flags": "".join(sorted(flow.tcp_flags)) or None,
        "iface": flow.iface,
        "capture_scope": flow.capture_scope,
    }


async def insert_flows(session: AsyncSession, flows: Sequence[Flow]) -> None:
    if flows:
        # Insert de Core sobre la tabla, no del ORM: el ORM omite las columnas con None y agrupa
        # las filas por forma, lo que partía 5.000 flujos en ~100 INSERT (7 veces más lento).
        await session.execute(insert(cast(Table, FlowRow.__table__)), [flow_row(f) for f in flows])


async def add_traffic_stats(
    session: AsyncSession,
    rows: Sequence[StatRow],
    tz: ZoneInfo = UTC_ZONE,
) -> None:
    """Suma los contadores a sus celdas de minuto, hora y día (las crea si no existen).

    Escribir las tres granularidades a la vez deja los resúmenes listos desde el primer
    momento; la retención (Fase 8) solo borra el detalle antiguo.
    """
    if not rows:
        return
    cells: dict[tuple[Any, ...], list[int]] = defaultdict(lambda: [0, 0])
    for row in rows:
        k = row.key
        dims = (k.device_mac, k.ip, k.protocol, k.service[:40], k.direction, k.traffic_scope)
        for granularity, start in (
            ("minute", floor_minute(k.bucket)),
            ("hour", floor_hour(k.bucket)),
            ("day", floor_day(k.bucket, tz)),
        ):
            cell = cells[(granularity, start, *dims)]
            cell[0] += row.packets
            cell[1] += row.bytes
    values = [
        {
            "granularity": key[0],
            "bucket_start": key[1],
            "device_mac": key[2],
            "ip": key[3],
            "protocol": key[4],
            "service": key[5],
            "direction": key[6],
            "traffic_scope": key[7],
            "packets": packets,
            "bytes": size,
        }
        for key, (packets, size) in cells.items()
    ]
    await upsert_stat_values(session, values)


async def upsert_stat_values(session: AsyncSession, values: list[dict[str, Any]]) -> None:
    table = cast(Table, TrafficStat.__table__)
    stmt = dialect_insert(session, table)
    stmt = stmt.on_conflict_do_update(
        index_elements=[
            "granularity",
            "bucket_start",
            "device_mac",
            "ip",
            "protocol",
            "service",
            "direction",
            "traffic_scope",
        ],
        set_={
            "packets": table.c.packets + stmt.excluded.packets,
            "bytes": table.c.bytes + stmt.excluded.bytes,
        },
    )
    # Lotes moderados: SQLite limita el número de parámetros por sentencia.
    for start in range(0, len(values), 500):
        await session.execute(stmt, values[start : start + 500])
