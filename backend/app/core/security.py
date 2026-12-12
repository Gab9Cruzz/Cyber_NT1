"""Contraseñas (argon2) y tokens de sesión (JWT HS256) de la API (D-08)."""

from __future__ import annotations

import logging
import os
import secrets
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.core.config import Settings

logger = logging.getLogger("netsentinel.security")

_hasher = PasswordHasher()
ALGORITHM = "HS256"
MIN_PASSWORD_LENGTH = 10


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def password_problem(password: str) -> str | None:
    """Motivo por el que una contraseña nueva no es aceptable (o None)."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"La contraseña debe tener al menos {MIN_PASSWORD_LENGTH} caracteres."
    if password.lower() in {"password1234", "contraseña123", "netsentinel", "administrador"}:
        return "Esa contraseña es demasiado común."
    return None


@lru_cache(maxsize=4)
def _secret_from_file(path: str) -> str:
    target = os.fspath(path)
    if os.path.isfile(target):
        with open(target, encoding="utf-8") as fh:
            value = fh.read().strip()
        if len(value) >= 32:
            return value
    value = secrets.token_urlsafe(48)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(value)
    logger.info("Generado un secreto JWT nuevo en %s", target)
    return value


def jwt_secret(settings: Settings) -> str:
    configured = settings.jwt_secret.get_secret_value()
    if configured:
        if len(configured) < 32:
            raise ValueError("NS_JWT_SECRET debe tener al menos 32 caracteres")
        return configured
    return _secret_from_file(str(settings.config_dir / "jwt_secret"))


def create_token(settings: Settings, username: str, version: int = 0) -> tuple[str, int]:
    expires_in = settings.jwt_ttl_minutes * 60
    now = datetime.now(tz=UTC)
    payload = {
        "sub": username,
        "ver": version,  # versión de sesión del usuario (cambia con la contraseña)
        "iat": now,
        "exp": now + timedelta(seconds=expires_in),
        "iss": "netsentinel",
    }
    return jwt.encode(payload, jwt_secret(settings), algorithm=ALGORITHM), expires_in


def decode_token(settings: Settings, token: str) -> dict[str, Any] | None:
    try:
        data: dict[str, Any] = jwt.decode(
            token,
            jwt_secret(settings),
            algorithms=[ALGORITHM],
            issuer="netsentinel",
            options={"require": ["exp", "sub", "iat"]},
        )
    except jwt.PyJWTError:
        return None
    return data
