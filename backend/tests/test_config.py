import pytest

from app.core.config import Settings


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Aísla las pruebas de cualquier NS_* del entorno del desarrollador."""
    for name in ("NS_API_HOST", "NS_API_PORT", "NS_LOG_LEVEL", "NS_LLM_ENABLED"):
        monkeypatch.delenv(name, raising=False)


def test_defaults_are_secure() -> None:
    settings = Settings(_env_file=None)

    assert settings.api_host == "127.0.0.1"
    assert settings.llm_enabled is False


def test_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NS_API_PORT", "9000")
    monkeypatch.setenv("NS_LOG_LEVEL", "DEBUG")

    settings = Settings(_env_file=None)

    assert settings.api_port == 9000
    assert settings.log_level == "DEBUG"
