"""Unit tests for OWASP ZAP adapter (Phase 3)."""

import pytest

from bountypilot.core.exceptions import ToolNotFoundError
from bountypilot.recon.adapters.zap import ZapAdapter


def test_zap_adapter_unavailable_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    # Ensure neither binary nor HTTP API is detected
    monkeypatch.setattr("shutil.which", lambda _cmd: None)

    adapter = ZapAdapter(api_url="http://127.0.0.1:59999")
    status = adapter.check_availability()

    assert status.available is False
    assert "not found" in status.reason

    with pytest.raises(ToolNotFoundError) as exc_info:
        adapter.run("http://127.0.0.1:8000")
    assert "Cannot execute OWASP ZAP" in str(exc_info.value)


def test_zap_adapter_detects_api_daemon(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    def mock_get(url: str, **_kwargs: object) -> httpx.Response:
        if "/JSON/core/view/version/" in url:
            return httpx.Response(200, json={"version": "2.14.0"})
        if "/JSON/alert/view/alertsByRisk/" in url:
            return httpx.Response(
                200,
                json={
                    "alertsByRisk": [
                        {
                            "risk": "High",
                            "name": "SQL Injection",
                            "url": "http://127.0.0.1:8000/api/users",
                        }
                    ]
                },
            )
        return httpx.Response(404)

    monkeypatch.setattr("httpx.Client.get", lambda _self, url, **kwargs: mock_get(url, **kwargs))

    adapter = ZapAdapter(api_url="http://127.0.0.1:8080")
    status = adapter.check_availability()
    assert status.available is True
    assert status.name == "zap_api"
    assert status.version == "2.14.0"

    result = adapter.run("http://127.0.0.1:8000")
    assert result["tool"] == "zap_api"
    assert len(result["alerts"]) == 1
    assert result["alerts"][0]["name"] == "SQL Injection"
