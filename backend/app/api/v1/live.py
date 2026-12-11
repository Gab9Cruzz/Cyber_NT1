"""WebSocket de métricas en vivo: reenvía lo que el worker publica en Redis Pub/Sub.

Autenticación: el navegador no puede poner cabeceras en un WebSocket, y un token en la URL
acabaría en los logs de acceso. Por eso el token viaja como subprotocolo:
    new WebSocket(url, ["bearer", token])
"""

from __future__ import annotations

import asyncio
import contextlib
import logging

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status
from redis.exceptions import RedisError

from app.api.deps import user_from_token
from app.core.config import LIVE_CHANNEL, LIVE_LAST_KEY

router = APIRouter()
logger = logging.getLogger("netsentinel.api")


def _token_from_subprotocols(websocket: WebSocket) -> str | None:
    header = websocket.headers.get("sec-websocket-protocol", "")
    parts = [p.strip() for p in header.split(",") if p.strip()]
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1]
    return None


@router.websocket("/ws/live")
async def live(websocket: WebSocket) -> None:
    app = websocket.app
    token = _token_from_subprotocols(websocket)
    async with app.state.sessionmaker() as session:
        user = await user_from_token(session, app.state.settings, token) if token else None
    if user is None or user.must_change_password:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="No autenticado")
        return
    await websocket.accept(subprotocol="bearer")

    client = app.state.redis
    try:
        pubsub = client.pubsub()
        await pubsub.subscribe(LIVE_CHANNEL)
    except RedisError:
        await websocket.close(code=status.WS_1011_INTERNAL_ERROR, reason="Redis no disponible")
        return

    async def forward() -> None:
        last = await client.get(LIVE_LAST_KEY)
        if last is not None:
            await websocket.send_text(last.decode() if isinstance(last, bytes) else last)
        while True:
            message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
            if message is not None:
                data = message["data"]
                await websocket.send_text(data.decode() if isinstance(data, bytes) else data)

    async def watch_disconnect() -> None:
        with contextlib.suppress(WebSocketDisconnect):
            while True:
                await websocket.receive_text()  # el cliente no envía nada útil; detecta cierre

    tasks = [asyncio.create_task(forward()), asyncio.create_task(watch_disconnect())]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            if task.exception() and not isinstance(task.exception(), WebSocketDisconnect):
                logger.warning("WebSocket en vivo cerrado por error: %s", task.exception())
    finally:
        for task in tasks:
            task.cancel()
        with contextlib.suppress(Exception):
            await pubsub.unsubscribe(LIVE_CHANNEL)
            await pubsub.aclose()
        with contextlib.suppress(Exception):
            await websocket.close()
