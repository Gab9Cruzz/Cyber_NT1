"""Inicio de sesión y gestión de la contraseña propia."""

from __future__ import annotations

import time
from collections import defaultdict, deque

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select

from app.api.deps import PendingUserDep, SessionDep, SettingsDep
from app.api.schemas import ChangePasswordRequest, LoginRequest, TokenResponse, UserOut
from app.core.security import (
    create_token,
    hash_password,
    needs_rehash,
    password_problem,
    verify_password,
)
from app.models.db import User, now_utc

router = APIRouter(prefix="/auth", tags=["auth"])

MAX_FAILURES = 5
FAILURE_WINDOW = 300.0
# Hash ficticio para que un usuario inexistente tarde lo mismo que una contraseña errónea.
_DUMMY_HASH = hash_password("netsentinel-dummy-password")


class LoginThrottle:
    """Limita los intentos fallidos por IP de origen (protección básica contra fuerza bruta)."""

    def __init__(self) -> None:
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def blocked(self, key: str, now: float) -> bool:
        failures = self._failures[key]
        while failures and failures[0] < now - FAILURE_WINDOW:
            failures.popleft()
        return len(failures) >= MAX_FAILURES

    def fail(self, key: str, now: float) -> None:
        self._failures[key].append(now)

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)


def _throttle(request: Request) -> LoginThrottle:
    throttle: LoginThrottle | None = getattr(request.app.state, "login_throttle", None)
    if throttle is None:
        throttle = LoginThrottle()
        request.app.state.login_throttle = throttle
    return throttle


@router.post("/login")
async def login(
    body: LoginRequest, request: Request, session: SessionDep, settings: SettingsDep
) -> TokenResponse:
    """Devuelve un token JWT de vida corta para usar como `Authorization: Bearer <token>`."""
    throttle = _throttle(request)
    key = request.client.host if request.client else "desconocido"
    now = time.monotonic()
    if throttle.blocked(key, now):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Demasiados intentos fallidos. Espera unos minutos.",
        )
    user = await session.scalar(select(User).where(User.username == body.username))
    valid = verify_password(user.password_hash if user else _DUMMY_HASH, body.password)
    if user is None or not valid:
        throttle.fail(key, now)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Usuario o contraseña incorrectos")
    throttle.reset(key)
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    user.last_login = now_utc()
    await session.commit()
    token, expires_in = create_token(settings, user.username, user.token_version)
    return TokenResponse(
        access_token=token, expires_in=expires_in, must_change_password=user.must_change_password
    )


@router.get("/me")
async def me(user: PendingUserDep) -> UserOut:
    return UserOut.model_validate(user)


@router.post("/change-password")
async def change_password(
    body: ChangePasswordRequest, user: PendingUserDep, session: SessionDep, settings: SettingsDep
) -> TokenResponse:
    """Cambia la contraseña, cierra todas las demás sesiones y devuelve un token nuevo."""
    if not verify_password(user.password_hash, body.current_password):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "La contraseña actual no es correcta")
    problem = password_problem(body.new_password)
    if problem:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, problem)
    if body.new_password == body.current_password:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "La contraseña nueva debe ser distinta")
    user.password_hash = hash_password(body.new_password)
    user.must_change_password = False
    user.token_version += 1
    await session.commit()
    token, expires_in = create_token(settings, user.username, user.token_version)
    return TokenResponse(access_token=token, expires_in=expires_in, must_change_password=False)
