"""Dispositivos e historial de conexiones (flujos)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import Select, String, cast, func, or_, select

from app.api.deps import RANGES, PageDep, RangeName, SessionDep, UserDep
from app.api.schemas import DeviceOut, FlowOut, Paginated
from app.models.db import Device, Flow

router = APIRouter(tags=["inventory"])

DeviceSort = Literal["last_seen", "first_seen", "bytes", "mac", "hostname"]
FlowSort = Literal["first_seen", "last_seen", "bytes", "packets"]


async def _paginate(session: SessionDep, stmt: Select[Any], page: PageDep) -> tuple[list[Any], int]:
    total = await session.scalar(select(func.count()).select_from(stmt.order_by(None).subquery()))
    rows = (await session.scalars(stmt.offset(page.offset).limit(page.page_size))).all()
    return list(rows), int(total or 0)


@router.get("/devices")
async def list_devices(
    _: UserDep,
    session: SessionDep,
    page: PageDep,
    q: Annotated[str | None, Query(max_length=100, description="Busca en MAC, IP o nombre")] = None,
    sort: DeviceSort = "last_seen",
) -> Paginated[DeviceOut]:
    """Inventario de dispositivos vistos (parcial con alcance host_local, D-04)."""
    stmt = select(Device)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(Device.mac).like(like),
                func.lower(Device.hostname).like(like),
                func.lower(Device.vendor).like(like),
                func.lower(cast(Device.ips, String)).like(like),
            )
        )
    order: Any = {
        "last_seen": Device.last_seen.desc(),
        "first_seen": Device.first_seen.desc(),
        "bytes": (Device.bytes_sent + Device.bytes_received).desc(),
        "mac": Device.mac.asc(),
        "hostname": Device.hostname.asc(),
    }[sort]
    items, total = await _paginate(session, stmt.order_by(order, Device.id), page)
    return Paginated[DeviceOut](
        items=[DeviceOut.model_validate(d) for d in items],
        total=total,
        page=page.page,
        page_size=page.page_size,
    )


@router.get("/devices/{mac}")
async def get_device(mac: str, _: UserDep, session: SessionDep) -> DeviceOut:
    device = await session.scalar(select(Device).where(Device.mac == mac.lower()))
    if device is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Dispositivo no encontrado")
    return DeviceOut.model_validate(device)


def flow_filters(
    ip: str | None = None,
    port: int | None = None,
    protocol: str | None = None,
    service: str | None = None,
    scope: Literal["local", "internet"] | None = None,
    direction: Literal["inbound", "outbound", "other"] | None = None,
    device: str | None = None,
    domain: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
) -> list[object]:
    clauses: list[object] = []
    if ip:
        clauses.append(or_(Flow.src_ip == ip, Flow.dst_ip == ip))
    if port is not None:
        clauses.append(or_(Flow.src_port == port, Flow.dst_port == port))
    if protocol:
        clauses.append(Flow.protocol == protocol.upper())
    if service:
        clauses.append(Flow.service == service)
    if scope:
        clauses.append(Flow.traffic_scope == scope)
    if direction:
        clauses.append(Flow.direction == direction)
    if device:
        clauses.append(Flow.device_mac == device.lower())
    if domain:
        clauses.append(func.lower(Flow.domain).like(f"%{domain.lower()}%"))
    if start:
        clauses.append(Flow.last_seen >= start)
    if end:
        clauses.append(Flow.first_seen < end)
    return clauses


@router.get("/flows")
async def list_flows(
    _: UserDep,
    session: SessionDep,
    page: PageDep,
    ip: Annotated[str | None, Query(max_length=45)] = None,
    port: Annotated[int | None, Query(ge=0, le=65535)] = None,
    protocol: Annotated[str | None, Query(max_length=10)] = None,
    service: Annotated[str | None, Query(max_length=40)] = None,
    scope: Literal["local", "internet"] | None = None,
    direction: Literal["inbound", "outbound", "other"] | None = None,
    device: Annotated[str | None, Query(max_length=17)] = None,
    domain: Annotated[str | None, Query(max_length=253)] = None,
    start: datetime | None = None,
    end: datetime | None = None,
    range_: Annotated[
        RangeName | None, Query(alias="range", description="Atajo: últimos 1h, 24h, 7d...")
    ] = None,
    sort: FlowSort = "first_seen",
) -> Paginated[FlowOut]:
    """Historial de conexiones con filtros, paginado."""
    if range_ is not None and start is None:
        start = datetime.now(UTC) - RANGES[range_]
    clauses = flow_filters(
        ip, port, protocol, service, scope, direction, device, domain, start, end
    )
    order: Any = {
        "first_seen": Flow.first_seen.desc(),
        "last_seen": Flow.last_seen.desc(),
        "bytes": (Flow.bytes_out + Flow.bytes_in).desc(),
        "packets": (Flow.packets_out + Flow.packets_in).desc(),
    }[sort]
    stmt = select(Flow).where(*clauses).order_by(order, Flow.id.desc())  # type: ignore[arg-type]
    items, total = await _paginate(session, stmt, page)
    return Paginated[FlowOut](
        items=[FlowOut.model_validate(f) for f in items],
        total=total,
        page=page.page,
        page_size=page.page_size,
    )
