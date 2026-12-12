from fastapi.testclient import TestClient

from app import __version__
from app.main import create_app
from tests.conftest import LOCAL_URL


def test_health_returns_ok() -> None:
    client = TestClient(create_app(), base_url=LOCAL_URL)

    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": __version__}


def test_health_is_documented_in_openapi() -> None:
    client = TestClient(create_app(), base_url=LOCAL_URL)

    spec = client.get("/api/openapi.json").json()

    assert "/api/v1/health" in spec["paths"]


def test_unexpected_host_header_is_rejected() -> None:
    """Defensa contra DNS rebinding: un dominio ajeno que resuelve a 127.0.0.1 no entra."""
    client = TestClient(create_app(), base_url=LOCAL_URL)

    assert client.get("/api/v1/health", headers={"Host": "evil.example"}).status_code == 400
    assert client.get("/api/v1/health", headers={"Host": "localhost:8000"}).status_code == 200
