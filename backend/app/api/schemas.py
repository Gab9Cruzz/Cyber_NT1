"""Esquemas de entrada y salida de la API (se publican en OpenAPI: /api/docs)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105 - tipo de token, no un secreto
    expires_in: int
    must_change_password: bool


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    username: str
    must_change_password: bool
    last_login: datetime | None


class RangeOut(BaseModel):
    start: datetime
    end: datetime
    granularity: str


class TotalsOut(BaseModel):
    total_bytes: int
    packets: int
    upload_bytes: int
    download_bytes: int
    other_bytes: int
    internet_bytes: int
    local_bytes: int


class BreakdownItem(BaseModel):
    key: str
    bytes: int
    packets: int
    upload_bytes: int
    download_bytes: int
    share: float
    hostname: str | None = None
    vendor: str | None = None
    ips: list[str] | None = None
    is_local_host: bool | None = None


class SeriesPoint(BaseModel):
    start: datetime
    bytes: int
    packets: int
    upload_bytes: int
    download_bytes: int
    zscore: float | None = None
    mean_bytes: float | None = None


class TotalsResponse(BaseModel):
    range: RangeOut
    totals: TotalsOut
    visibility_note: str


class BreakdownResponse(BaseModel):
    range: RangeOut
    dimension: str
    items: list[BreakdownItem]


class SeriesResponse(BaseModel):
    range: RangeOut
    step: str
    points: list[SeriesPoint]
    peaks: list[SeriesPoint]


class DeviceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    mac: str
    ips: list[str]
    hostname: str | None
    vendor: str | None
    is_local_host: bool
    first_seen: datetime
    last_seen: datetime
    packets_sent: int
    bytes_sent: int
    packets_received: int
    bytes_received: int
    visibility_scope: str


class FlowOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    src_mac: str | None
    dst_mac: str | None
    device_mac: str | None
    service: str
    domain: str | None
    traffic_scope: str
    direction: str
    first_seen: datetime
    last_seen: datetime
    packets_out: int
    bytes_out: int
    packets_in: int
    bytes_in: int
    tcp_flags: str | None
    iface: str | None
    capture_scope: str


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_id: str
    title: str
    behavior: str
    description: str
    reason: str
    classification: str
    classification_label: str = ""
    severity: str
    confidence: float
    status: str
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime
    src_ip: str | None
    dst_ip: str | None
    dst_port: int | None
    device_mac: str | None
    domain: str | None
    evidence: dict[str, Any]
    count: int
    notes: str | None


class AlertUpdate(BaseModel):
    status: Literal["open", "acknowledged", "resolved", "false_positive"] | None = None
    notes: str | None = Field(default=None, max_length=4000)


class Paginated[T](BaseModel):
    items: list[T]
    total: int
    page: int
    page_size: int
