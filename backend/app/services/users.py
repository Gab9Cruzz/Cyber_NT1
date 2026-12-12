"""Alta del administrador inicial (D-08)."""

from __future__ import annotations

import logging
import secrets

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.security import hash_password
from app.models.db import User

logger = logging.getLogger("netsentinel.api")


async def ensure_admin(session: AsyncSession, settings: Settings) -> str | None:
    """Crea el administrador si no hay usuarios. Devuelve la contraseña si se generó."""
    if await session.scalar(select(func.count()).select_from(User)):
        return None
    configured = settings.admin_password.get_secret_value()
    password = configured or secrets.token_urlsafe(12)
    session.add(
        User(
            username=settings.admin_username,
            password_hash=hash_password(password),
            must_change_password=not configured,
        )
    )
    await session.commit()
    if configured:
        logger.info(
            "Usuario administrador '%s' creado (NS_ADMIN_PASSWORD)", settings.admin_username
        )
        return None
    logger.warning(
        "Usuario administrador '%s' creado con la contraseña temporal: %s  "
        "(se mostrará solo esta vez; cámbiala al entrar)",
        settings.admin_username,
        password,
    )
    return password
