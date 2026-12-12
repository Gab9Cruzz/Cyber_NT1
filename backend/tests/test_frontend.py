"""La API sirve la web compilada con una política CSP estricta."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import CONTENT_SECURITY_POLICY, IMMUTABLE_CACHE, create_app
from tests.conftest import LOCAL_URL

INDEX = "<!doctype html><title>NetSentinel</title>"


@pytest.fixture
def web(tmp_path: Path) -> TestClient:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text(INDEX, encoding="utf-8")
    (dist / "assets" / "app-1a2b.js").write_text("console.log(1)", encoding="utf-8")
    (dist / "favicon.svg").write_text("<svg/>", encoding="utf-8")
    (tmp_path / "secreto.txt").write_text("no", encoding="utf-8")
    settings = Settings(_env_file=None, frontend_dir=dist)
    return TestClient(create_app(settings), base_url=LOCAL_URL)


def test_root_and_client_routes_return_the_app(web: TestClient) -> None:
    for path in ("/", "/alertas", "/dispositivos/02:00:00:00:00:10"):
        response = web.get(path)
        assert response.status_code == 200, path
        assert response.text == INDEX
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["content-security-policy"] == CONTENT_SECURITY_POLICY
        assert web.head(path).status_code == 200, path


def test_static_files_are_served_and_hashed_assets_cached(web: TestClient) -> None:
    asset = web.get("/assets/app-1a2b.js")
    assert asset.status_code == 200
    assert asset.text == "console.log(1)"
    assert asset.headers["cache-control"] == IMMUTABLE_CACHE
    assert web.get("/favicon.svg").headers["cache-control"] == "no-store"


def test_files_outside_the_build_are_not_reachable(web: TestClient) -> None:
    for path in ("/../secreto.txt", "/%2e%2e/secreto.txt", "/assets/..%2f..%2fsecreto.txt"):
        assert web.get(path).text != "no", path


def test_api_and_websocket_paths_are_not_swallowed_by_the_app(web: TestClient) -> None:
    assert web.get("/api/v1/health").json()["status"] == "ok"
    for path in ("/api", "/api/v1/no-existe", "/ws/otra", "/assets/borrado-9z.js"):
        response = web.get(path)
        assert response.status_code == 404, path
        assert response.json() == {"detail": "Not Found"}


def test_swagger_ui_is_exempt_from_the_csp(web: TestClient) -> None:
    """Swagger UI necesita scripts en línea y de su CDN."""
    docs = web.get("/api/docs")
    assert docs.status_code == 200
    assert "content-security-policy" not in docs.headers


def test_without_a_build_only_the_api_is_served(tmp_path: Path) -> None:
    settings = Settings(_env_file=None, frontend_dir=tmp_path / "vacio")
    client = TestClient(create_app(settings), base_url=LOCAL_URL)
    assert client.get("/").status_code == 404
    assert client.get("/api/v1/health").status_code == 200
