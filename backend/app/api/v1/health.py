"""Endpoint de salud: indica que la API está viva. Público y sin datos sensibles."""

from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel

from app import __version__

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    status: Literal["ok"]
    version: str


@router.get("/health")
def get_health() -> HealthResponse:
    """Comprobación de vida (liveness). La de dependencias llegará con la API completa."""
    return HealthResponse(status="ok", version=__version__)
