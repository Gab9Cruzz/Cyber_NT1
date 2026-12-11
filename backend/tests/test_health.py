from fastapi.testclient import TestClient

from app import __version__
from app.main import create_app


def test_health_returns_ok() -> None:
    client = TestClient(create_app())

    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": __version__}


def test_health_is_documented_in_openapi() -> None:
    client = TestClient(create_app())

    spec = client.get("/api/openapi.json").json()

    assert "/api/v1/health" in spec["paths"]
