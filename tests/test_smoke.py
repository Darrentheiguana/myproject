"""Step 1 smoke tests: the package imports and the configuration behaves."""
import pytest

from app.config import load_settings


def test_package_imports():
    import app
    import app.alerts, app.db, app.detection, app.feeds, app.interceptor, app.plugins, app.web  # noqa: F401

    assert app.__version__


def test_default_settings():
    cfg = load_settings()
    assert cfg.dns_bind_port > 0
    assert cfg.upstream_mode in {"dot", "plain"}
    assert cfg.database_url.startswith(("sqlite", "postgresql"))


def test_invalid_threshold_is_rejected(monkeypatch):
    monkeypatch.setenv("DGA_THRESHOLD", "2.5")
    with pytest.raises(ValueError):
        load_settings()


def test_invalid_sinkhole_mode_is_rejected(monkeypatch):
    monkeypatch.setenv("SINKHOLE_MODE", "banana")
    with pytest.raises(ValueError):
        load_settings()
