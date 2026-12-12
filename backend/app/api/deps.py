"""Dependencias comunes de la API: sesión de BD, Redis, usuario autenticado y rangos de tiempo."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

import redis.asyncio as aioredis
from fastapi import Depends, HTTPException, Query, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.security import decode_token
from app.models.db import User

bearer = HTTPBearer(auto_error=False, description="Token obtenido en /api/v1/auth/login")

RangeName = Literal["1h", "6h", "24h", "7d", "30d", "90d", "365d"]
RANGES: dict[str, timedelta] = {
    "1h": timedelta(hours=1),
    "6h": timedelta(hours=6),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
    "90d": timedelta(days=90),
    "365d": timedelta(days=365),
}


def get_app_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    async with request.app.state.sessionmaker() as session:
        yield session


def get_redis(request: Request) -> aioredis.Redis:
    client: aioredis.Redis = request.app.state.redis
    return client


SessionDep = Annotated[AsyncSession, Depends(get_session)]
SettingsDep = Annotated[Settings, Depends(get_app_settings)]
RedisDep = Annotated[aioredis.Redis, Depends(get_redis)]

UNAUTHORIZED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="No autenticado o sesión caducada",
    headers={"WWW-Authenticate": "Bearer"},
)


async def user_from_token(session: AsyncSession, settings: Settings, token: str) -> User | None:
    claims = decode_token(settings, token)
    if claims is None:
        return None
    user = await session.scalar(select(User).where(User.username == claims["sub"]))
    if user is None or claims.get("ver", 0) != user.token_version:
        return None  # token anterior a un cambio de contraseña
    return user


PASSWORD_CHANGE_REQUIRED = HTTPException(
    status_code=status.HTTP_403_FORBIDDEN,
    detail="Debes cambiar la contraseña inicial antes de usar la API",
)


async def authenticated_user(
    session: SessionDep,
    settings: SettingsDep,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> User:
    """Usuario del token, aunque aún tenga pendiente cambiar la contraseña inicial."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise UNAUTHORIZED
    user = await user_from_token(session, settings, credentials.credentials)
    if user is None:
        raise UNAUTHORIZED
    return user


PendingUserDep = Annotated[User, Depends(authenticated_user)]


async def current_user(user: PendingUserDep) -> User:
    """Usuario autenticado y con la contraseña inicial ya cambiada (lo exige el servidor)."""
    if user.must_change_password:
        raise PASSWORD_CHANGE_REQUIRED
    return user


UserDep = Annotated[User, Depends(current_user)]


@dataclass(frozen=True, slots=True)
class TimeRange:
    start: datetime
    end: datetime


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def time_range(
    range_: Annotated[
        RangeName | None, Query(alias="range", description="Atajo: últimos 1h, 24h, 7d...")
    ] = None,
    start: Annotated[
        datetime | None, Query(description="Inicio (ISO 8601; UTC si sin zona)")
    ] = None,
    end: Annotated[datetime | None, Query(description="Fin exclusivo (ISO 8601)")] = None,
) -> TimeRange:
    now = datetime.now(tz=UTC)
    end_dt = _aware(end) if end else now
    start_dt = _aware(start) if start is not None else end_dt - RANGES[range_ or "24h"]
    if start_dt >= end_dt:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "start debe ser anterior a end")
    if end_dt - start_dt > timedelta(days=3660):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Rango máximo: 10 años")
    return TimeRange(start_dt, end_dt)


RangeDep = Annotated[TimeRange, Depends(time_range)]


@dataclass(frozen=True, slots=True)
class Page:
    page: int
    page_size: int

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


def pagination(
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 50,
) -> Page:
    return Page(page, page_size)


PageDep = Annotated[Page, Depends(pagination)]
