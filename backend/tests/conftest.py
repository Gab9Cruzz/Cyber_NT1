import json
from pathlib import Path
from typing import Any

import pytest

from app.core.config import REPO_ROOT

# Las pruebas hablan con la API como el navegador local (la API rechaza otros Host).
LOCAL_URL = "http://127.0.0.1"
FIXTURES = REPO_ROOT / "tests" / "fixtures"


def load_expected(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / f"{name}.expected.json").read_text("utf-8"))
    return data


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


def migrate(url: str) -> None:
    """Aplica todas las migraciones de Alembic (desde cero) sobre `url`."""
    from alembic import command

    from app.database.__main__ import alembic_config

    command.upgrade(alembic_config(url), "head")


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    """Base de datos SQLite temporal con el esquema creado por las migraciones."""
    url = f"sqlite+aiosqlite:///{(tmp_path / 'ns.db').as_posix()}"
    migrate(url)
    return url
