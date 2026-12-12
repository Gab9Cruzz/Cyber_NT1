"""Pruebas de integración de la API: autenticación, endpoints, filtros, WebSocket."""

import asyncio
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import fakeredis
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncEngine
from starlette.websockets import WebSocketDisconnect

from app.core.config import LIVE_LAST_KEY, Settings
from app.database.session import make_engine, make_sessionmaker
from app.detection.engine import build_engine
from app.detection.iocs import Ioc, IocSet
from app.main import create_app
from app.worker.pipeline import Pipeline
from app.worker.runner import import_pcap
from tests.conftest import FIXTURES, LOCAL_URL, load_expected

PASSWORD = "clave-de-pruebas-123"
WS_URL = LOCAL_URL.replace("http", "ws") + "/ws/live"
DAY = {"start": "2026-01-01T00:00:00Z", "end": "2026-01-02T00:00:00Z"}


def _settings(tmp_path: Path, db_url: str, **extra: Any) -> Settings:
    values: dict[str, Any] = {
        "database_url": db_url,
        "admin_password": PASSWORD,
        "jwt_secret": "s" * 48,
        "config_dir": tmp_path,
        "reports_dir": tmp_path / "reports",
        "timezone": "UTC",
        "frontend_dir": tmp_path / "sin-web",
    }
    return Settings(_env_file=None, **(values | extra))


def _dispose(client: TestClient, engine: AsyncEngine) -> None:
    """El motor inyectado en create_app no lo cierra la app: se cierra en el bucle del cliente."""
    assert client.portal is not None
    client.portal.call(engine.dispose)


async def _seed(db_url: str) -> None:
    engine = make_engine(db_url)
    sessionmaker = make_sessionmaker(engine)
    ioc = IocSet([Ioc("ip", "203.0.113.99", 0.95, "pruebas", "C2 de prueba")])
    for name in ("basic_mix", "beaconing", "port_scan"):
        pipeline = Pipeline(detector=build_engine(Settings(_env_file=None), iocs=ioc))
        await import_pcap(FIXTURES / f"{name}.pcap", ["192.168.1.10"], sessionmaker, pipeline)
    await engine.dispose()


@pytest.fixture
def redis_server() -> fakeredis.FakeServer:
    return fakeredis.FakeServer()


@pytest.fixture
def client(tmp_path: Path, db_url: str, redis_server: fakeredis.FakeServer) -> Iterator[TestClient]:
    asyncio.run(_seed(db_url))
    engine = make_engine(db_url)
    app = create_app(
        _settings(tmp_path, db_url),
        make_sessionmaker(engine),
        fakeredis.FakeAsyncRedis(server=redis_server),
    )
    with TestClient(app, base_url=LOCAL_URL) as test_client:
        yield test_client
        _dispose(test_client, engine)


@pytest.fixture
def auth(client: TestClient) -> dict[str, str]:
    response = client.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


PROTECTED_GETS = [
    "/api/v1/auth/me",
    "/api/v1/dashboard/summary",
    "/api/v1/traffic/totals",
    "/api/v1/traffic/breakdown",
    "/api/v1/traffic/series",
    "/api/v1/devices",
    "/api/v1/devices/02:00:00:00:00:10",
    "/api/v1/flows",
    "/api/v1/alerts",
    "/api/v1/alerts/1",
    "/api/v1/detection/summary",
    "/api/v1/capture/status",
    "/api/v1/live/last",
    "/api/v1/settings",
    "/api/v1/export/flows",
    "/api/v1/reports",
    "/api/v1/reports/1",
    "/api/v1/reports/1/download",
]


@pytest.mark.parametrize("path", PROTECTED_GETS)
def test_endpoints_require_authentication(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"Authorization": "Bearer basura"}).status_code == 401


def test_login_and_me(client: TestClient, auth: dict[str, str]) -> None:
    me = client.get("/api/v1/auth/me", headers=auth).json()

    assert me["username"] == "admin"
    assert me["must_change_password"] is False
    assert me["last_login"] is not None


def test_login_rejects_bad_credentials_and_throttles(client: TestClient) -> None:
    bad = {"username": "admin", "password": "incorrecta"}
    for _ in range(5):
        assert client.post("/api/v1/auth/login", json=bad).status_code == 401
    assert client.post("/api/v1/auth/login", json=bad).status_code == 429
    good = {"username": "admin", "password": PASSWORD}
    assert client.post("/api/v1/auth/login", json=good).status_code == 429  # sigue bloqueado


def test_unknown_user_gets_same_error(client: TestClient) -> None:
    response = client.post("/api/v1/auth/login", json={"username": "x", "password": "y"})
    assert response.status_code == 401
    assert response.json()["detail"] == "Usuario o contraseña incorrectos"


def test_generated_admin_must_change_password(tmp_path: Path, db_url: str) -> None:
    from app.services.users import ensure_admin

    settings = _settings(tmp_path, db_url, admin_password="")

    async def create() -> str | None:
        engine = make_engine(db_url)
        async with make_sessionmaker(engine)() as session:
            password = await ensure_admin(session, settings)
        await engine.dispose()
        return password

    password = asyncio.run(create())
    assert password and len(password) >= 12
    engine = make_engine(db_url)
    app = create_app(settings, make_sessionmaker(engine), fakeredis.FakeAsyncRedis())
    with TestClient(app, base_url=LOCAL_URL) as client:
        token = client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": password}
        ).json()
        assert token["must_change_password"] is True
        headers = {"Authorization": f"Bearer {token['access_token']}"}
        # El servidor (no solo el frontend) bloquea la API hasta cambiar la contraseña.
        assert client.get("/api/v1/devices", headers=headers).status_code == 403
        assert client.get("/api/v1/auth/me", headers=headers).status_code == 200
        short = {"current_password": password, "new_password": "corta"}
        assert (
            client.post("/api/v1/auth/change-password", json=short, headers=headers).status_code
            == 400
        )
        # Otra sesión abierta antes del cambio (p. ej. un token robado).
        other = client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": password}
        ).json()
        other_headers = {"Authorization": f"Bearer {other['access_token']}"}
        body = {"current_password": password, "new_password": "una-clave-nueva-larga"}
        changed = client.post("/api/v1/auth/change-password", json=body, headers=headers)
        assert changed.status_code == 200
        assert changed.json()["must_change_password"] is False
        new_headers = {"Authorization": f"Bearer {changed.json()['access_token']}"}
        # Cambiar la contraseña cierra todas las sesiones anteriores, incluida la propia...
        assert client.get("/api/v1/auth/me", headers=headers).status_code == 401
        assert client.get("/api/v1/auth/me", headers=other_headers).status_code == 401
        # ...y el token devuelto sustituye al anterior.
        assert (
            client.get("/api/v1/auth/me", headers=new_headers).json()["must_change_password"]
            is False
        )
        assert client.get("/api/v1/devices", headers=new_headers).status_code == 200
        # La contraseña nueva funciona en un login normal.
        relogin = {"username": "admin", "password": "una-clave-nueva-larga"}
        assert client.post("/api/v1/auth/login", json=relogin).status_code == 200
        _dispose(client, engine)


def test_traffic_endpoints(client: TestClient, auth: dict[str, str]) -> None:
    total = sum(load_expected(n)["total_bytes"] for n in ("basic_mix", "beaconing", "port_scan"))

    totals = client.get("/api/v1/traffic/totals", params=DAY, headers=auth).json()
    assert totals["totals"]["total_bytes"] == total
    assert "host_local" in totals["visibility_note"]

    protocols = client.get(
        "/api/v1/traffic/breakdown", params=DAY | {"dimension": "protocol"}, headers=auth
    ).json()
    assert sum(i["bytes"] for i in protocols["items"]) == total

    series = client.get(
        "/api/v1/traffic/series", params=DAY | {"step": "hour"}, headers=auth
    ).json()
    assert len(series["points"]) == 24
    assert sum(p["bytes"] for p in series["points"]) == total

    device = client.get(
        "/api/v1/traffic/totals", params=DAY | {"device": "02:00:00:00:00:20"}, headers=auth
    ).json()
    assert 0 < device["totals"]["total_bytes"] < total


def test_invalid_range_is_rejected(client: TestClient, auth: dict[str, str]) -> None:
    params = {"start": "2026-01-02T00:00:00Z", "end": "2026-01-01T00:00:00Z"}
    assert client.get("/api/v1/traffic/totals", params=params, headers=auth).status_code == 422
    bad_dim = DAY | {"dimension": "nada"}
    assert client.get("/api/v1/traffic/breakdown", params=bad_dim, headers=auth).status_code == 422


def test_devices_and_flows(client: TestClient, auth: dict[str, str]) -> None:
    devices = client.get("/api/v1/devices", headers=auth).json()
    # Puerta de enlace, este equipo y laptop-ana (el escáner del pcap usa la MAC de laptop-ana).
    assert devices["total"] == 3
    found = client.get("/api/v1/devices", params={"q": "laptop"}, headers=auth).json()
    assert [d["hostname"] for d in found["items"]] == ["laptop-ana"]
    assert client.get("/api/v1/devices/02:00:00:00:00:99", headers=auth).status_code == 404

    https = client.get("/api/v1/flows", params={"service": "HTTPS"}, headers=auth).json()
    assert https["total"] == 1
    assert https["items"][0]["domain"] == "www.example.com"
    page = client.get("/api/v1/flows", params={"page_size": 10, "page": 2}, headers=auth).json()
    assert page["page"] == 2 and len(page["items"]) == 10
    internet = client.get("/api/v1/flows", params={"scope": "internet"}, headers=auth).json()
    assert all(f["traffic_scope"] == "internet" for f in internet["items"])
    beacons = client.get("/api/v1/flows", params={"ip": "203.0.113.99"}, headers=auth).json()
    assert beacons["total"] == 20


def test_alerts_workflow(client: TestClient, auth: dict[str, str]) -> None:
    alerts = client.get("/api/v1/alerts", params=DAY, headers=auth).json()
    rules = {a["rule_id"] for a in alerts["items"]}
    assert {"beaconing", "ioc_match", "confirmed_threat", "port_scan"} <= rules

    malicious = client.get(
        "/api/v1/alerts", params=DAY | {"classification": "malicious"}, headers=auth
    ).json()
    assert malicious["total"] == 1
    alert = malicious["items"][0]
    assert alert["classification_label"] == "Malicioso confirmado"
    for field in ("description", "reason", "behavior", "src_ip", "confidence", "evidence"):
        assert alert[field], field

    updated = client.patch(
        f"/api/v1/alerts/{alert['id']}",
        json={"status": "acknowledged", "notes": "Investigando"},
        headers=auth,
    ).json()
    assert updated["status"] == "acknowledged" and updated["notes"] == "Investigando"
    bad = client.patch(f"/api/v1/alerts/{alert['id']}", json={"status": "x"}, headers=auth)
    assert bad.status_code == 422

    summary = client.get("/api/v1/detection/summary", params=DAY, headers=auth).json()
    assert summary["by_classification"]["malicious"] == 1
    assert {r["id"] for r in summary["rules"]} >= {"port_scan", "beaconing", "new_device"}


def test_dashboard_summary(
    client: TestClient, auth: dict[str, str], redis_server: fakeredis.FakeServer
) -> None:
    live = {"ts": 1, "bps_in": 1000.0, "bps_out": 500.0, "active_flows": 7}
    fakeredis.FakeRedis(server=redis_server).set(LIVE_LAST_KEY, json.dumps(live))

    data = client.get("/api/v1/dashboard/summary", params=DAY, headers=auth).json()

    assert data["active_connections"] == 7
    assert data["devices"] == 3
    assert data["alerts_malicious_open"] == 1
    assert data["top_devices"][0]["is_local_host"] is True
    assert data["capture"] is None  # sin agente en marcha
    assert data["series"]


def test_settings_roundtrip_and_validation(client: TestClient, auth: dict[str, str]) -> None:
    current = client.get("/api/v1/settings", headers=auth).json()
    assert current["settings"]["retention_minute_days"] == 7
    assert current["readonly"]["api_host"] == "127.0.0.1"

    saved = client.put("/api/v1/settings", json={"retention_flows_days": 60}, headers=auth)
    assert saved.status_code == 200
    assert (
        client.get("/api/v1/settings", headers=auth).json()["settings"]["retention_flows_days"]
        == 60
    )

    incoherent = {"retention_minute_days": 30, "retention_hour_days": 10}
    assert client.put("/api/v1/settings", json=incoherent, headers=auth).status_code == 422
    assert client.put("/api/v1/settings", json={"no_existe": 1}, headers=auth).status_code == 422


def test_openapi_documents_endpoints_and_security(client: TestClient) -> None:
    spec = client.get("/api/openapi.json").json()

    for path in ("/api/v1/traffic/series", "/api/v1/alerts/{alert_id}", "/api/v1/flows"):
        assert path in spec["paths"]
    assert "HTTPBearer" in spec["components"]["securitySchemes"]


def test_security_headers(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"


def test_websocket_requires_token(client: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect) as missing, client.websocket_connect(WS_URL) as ws:
        ws.receive_text()
    with (
        pytest.raises(WebSocketDisconnect) as forged,
        client.websocket_connect(WS_URL, subprotocols=["bearer", "token-falso"]) as ws,
    ):
        ws.receive_text()
    assert missing.value.code == forged.value.code == 1008  # política, no un fallo de Host


def test_websocket_streams_live_metrics(
    client: TestClient, auth: dict[str, str], redis_server: fakeredis.FakeServer
) -> None:
    token = auth["Authorization"].split()[1]
    fakeredis.FakeRedis(server=redis_server).set(LIVE_LAST_KEY, json.dumps({"bps_in": 42}))

    with client.websocket_connect(WS_URL, subprotocols=["bearer", token]) as ws:
        assert ws.accepted_subprotocol == "bearer"
        assert json.loads(ws.receive_text()) == {"bps_in": 42}


def test_export_flows_csv_json_pdf(client: TestClient, auth: dict[str, str]) -> None:
    total = client.get("/api/v1/flows", params=DAY | {"page_size": 1}, headers=auth).json()["total"]
    assert total > 0

    csv_resp = client.get("/api/v1/export/flows", params=DAY | {"format": "csv"}, headers=auth)
    assert csv_resp.status_code == 200
    assert csv_resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in csv_resp.headers["content-disposition"]
    assert csv_resp.headers["x-truncated"] == "false"
    lines = csv_resp.content.decode("utf-8-sig").strip().splitlines()
    assert lines[0].startswith("Inicio,Fin,Protocolo")
    assert len(lines) == total + 1  # cabecera + una fila por flujo

    json_resp = client.get("/api/v1/export/flows", params=DAY | {"format": "json"}, headers=auth)
    data = json_resp.json()
    assert data["dataset"] == "flows" and data["count"] == total == len(data["items"])
    assert {"src_ip", "dst_ip", "bytes_out"} <= set(data["items"][0])

    pdf_resp = client.get("/api/v1/export/flows", params=DAY | {"format": "pdf"}, headers=auth)
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-") and b"%%EOF" in pdf_resp.content[-1024:]


def test_export_filters_and_other_datasets(client: TestClient, auth: dict[str, str]) -> None:
    flows = client.get(
        "/api/v1/export/flows", params=DAY | {"format": "json", "port": 8443}, headers=auth
    ).json()
    assert flows["count"] > 0
    assert all(8443 in (i["src_port"], i["dst_port"]) for i in flows["items"])

    alerts_api = client.get("/api/v1/alerts", params=DAY, headers=auth).json()["total"]
    alerts = client.get(
        "/api/v1/export/alerts", params=DAY | {"format": "json"}, headers=auth
    ).json()
    assert alerts["count"] == alerts_api > 0

    devices = client.get("/api/v1/export/devices", params={"format": "json"}, headers=auth).json()
    assert devices["count"] == client.get("/api/v1/devices", headers=auth).json()["total"]
    assert devices["start"] is None  # el inventario no depende del periodo

    stats = client.get("/api/v1/export/stats", params=DAY | {"format": "json"}, headers=auth)
    rows = stats.json()["items"]
    totals = client.get("/api/v1/traffic/totals", params=DAY, headers=auth).json()["totals"]
    assert rows and sum(r["bytes"] for r in rows) == totals["total_bytes"] > 0
    for fmt in ("csv", "pdf"):
        assert (
            client.get(
                "/api/v1/export/alerts", params=DAY | {"format": fmt}, headers=auth
            ).status_code
            == 200
        )
    bad = client.get("/api/v1/export/passwords", headers=auth)
    assert bad.status_code == 422


def test_flows_accept_range_shortcut(client: TestClient, auth: dict[str, str]) -> None:
    # Los datos de prueba son de 2026-01-01: con "1h" (relativo a ahora) no aparece ninguno.
    recent = client.get("/api/v1/flows", params={"range": "1h"}, headers=auth).json()
    assert recent["total"] == 0
    assert client.get("/api/v1/flows", headers=auth).json()["total"] > 0


def test_reports_generate_list_and_download(client: TestClient, auth: dict[str, str]) -> None:
    assert client.post("/api/v1/reports/generate", json={"date": "2026-01-01"}).status_code == 401
    created = client.post("/api/v1/reports/generate", json={"date": "2026-01-01"}, headers=auth)
    assert created.status_code == 201, created.text
    report = created.json()
    assert report["has_pdf"] and report["has_json"]
    assert report["summary"]["date"] == "2026-01-01" and report["summary"]["alerts"] > 0

    listing = client.get("/api/v1/reports", headers=auth).json()
    assert listing["total"] == 1 and listing["items"][0]["id"] == report["id"]

    detail = client.get(f"/api/v1/reports/{report['id']}", headers=auth).json()
    totals = client.get("/api/v1/traffic/totals", params=DAY, headers=auth).json()["totals"]
    assert detail["content"]["aggregates"]["total_bytes"] == totals["total_bytes"]

    pdf = client.get(f"/api/v1/reports/{report['id']}/download", headers=auth)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")
    assert "attachment" in pdf.headers["content-disposition"]
    raw = client.get(
        f"/api/v1/reports/{report['id']}/download", params={"format": "json"}, headers=auth
    )
    assert raw.json()["aggregates"]["date"] == "2026-01-01"

    assert client.get("/api/v1/reports/999", headers=auth).status_code == 404
    future = client.post("/api/v1/reports/generate", json={"date": "2999-01-01"}, headers=auth)
    assert future.status_code == 422
