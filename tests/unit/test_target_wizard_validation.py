"""Unit and API integration tests for Target Registration validation & ScopeGuard pre-flight checks.

Verifies:
1. Pydantic TargetCreate validation (name stripping, length 2-120, description max 500, ports 1-65535).
2. FastAPI 422 structured error formatting.
3. Server-side pre-flight ScopeGuard validation (rejection of cloud metadata 169.254.169.254, loopback protection).
4. OWASP Juice Shop lab authorization (127.0.0.1 permitted only when allow_private_network=True).
"""

import os

import pytest
from fastapi.testclient import TestClient

from bountypilot.api.app import app
from bountypilot.api.database import get_database
from bountypilot.storage.database import Database


@pytest.fixture
def client(tmp_path: object) -> TestClient:
    db_file = str(tmp_path) + "/wizard_test.db"
    os.environ["BOUNTYPILOT_DB"] = db_file
    get_database.cache_clear()

    db = Database(db_file)
    db.init_schema()
    return TestClient(app)


def test_target_create_schema_name_validation(client: TestClient) -> None:
    # 1. Reject empty name
    res = client.post("/api/targets", json={"name": "", "raw_target": "https://example.com"})
    assert res.status_code == 422
    data = res.json()
    assert isinstance(data["detail"], list)
    assert any("name" in str(err.get("loc")) for err in data["detail"])

    # 2. Reject whitespace-only name
    res_ws = client.post("/api/targets", json={"name": "    ", "raw_target": "https://example.com"})
    assert res_ws.status_code == 422

    # 3. Reject name longer than 120 chars
    long_name = "A" * 121
    res_long = client.post(
        "/api/targets", json={"name": long_name, "raw_target": "https://example.com"}
    )
    assert res_long.status_code == 422

    # 4. Reject description longer than 500 chars
    long_desc = "D" * 501
    res_desc = client.post(
        "/api/targets",
        json={"name": "Valid Name", "description": long_desc, "raw_target": "https://example.com"},
    )
    assert res_desc.status_code == 422


def test_target_create_invalid_port_range(client: TestClient) -> None:
    # Port 0 is invalid
    res = client.post(
        "/api/targets",
        json={"name": "Test Port 0", "raw_target": "https://example.com", "allowed_ports": [0]},
    )
    assert res.status_code == 422

    # Port 70000 is invalid
    res2 = client.post(
        "/api/targets",
        json={
            "name": "Test Port 70000",
            "raw_target": "https://example.com",
            "allowed_ports": [70000],
        },
    )
    assert res2.status_code == 422


def test_cloud_metadata_unconditionally_blocked(client: TestClient) -> None:
    # Cloud metadata IP 169.254.169.254 must be rejected even if allow_private_network=True
    res = client.post(
        "/api/targets",
        json={
            "name": "Cloud Metadata Attempt",
            "raw_target": "http://169.254.169.254/latest/meta-data",
            "allow_private_network": True,
        },
    )
    assert res.status_code == 422
    assert "cloud metadata" in res.json()["detail"].lower()


def test_loopback_blocked_without_lab_mode(client: TestClient) -> None:
    # Loopback target rejected when allow_private_network is False
    res = client.post(
        "/api/targets",
        json={
            "name": "Local Juice Shop Unpermitted",
            "raw_target": "http://127.0.0.1:3000",
            "allow_private_network": False,
        },
    )
    assert res.status_code == 422
    assert "loopback" in res.json()["detail"].lower()


def test_loopback_allowed_with_lab_mode(client: TestClient) -> None:
    # Loopback target permitted when allow_private_network is True
    res = client.post(
        "/api/targets",
        json={
            "name": "OWASP Juice Shop Lab",
            "description": "Authorized local security assessment of OWASP Juice Shop",
            "raw_target": "http://127.0.0.1:3000",
            "allow_private_network": True,
            "allowed_ports": [3000],
        },
    )
    assert res.status_code == 201
    data = res.json()
    assert data["name"] == "OWASP Juice Shop Lab"
    assert data["target_definition"]["hostname"] == "127.0.0.1"
    assert data["target_definition"]["port"] == 3000
    assert data["target_definition"]["allow_private_network"] is True
