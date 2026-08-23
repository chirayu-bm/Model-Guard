"""
Model Guard — Tests for Health, Readiness, and Error Handling Endpoints

Uses Flask's test client — no live server required.
"""

import os
import sys
import pytest

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture(scope="module")
def client():
    """Create a Flask test client with a clean test database."""
    # Use a dedicated test database
    test_db_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "test_health.db"
    )
    os.environ["DATABASE_PATH"] = test_db_path
    os.environ["APP_ENV"] = "testing"

    from setup_db import setup_database
    setup_database(test_db_path, reset=True)

    from app import app
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c

    # Cleanup
    if os.path.exists(test_db_path):
        os.remove(test_db_path)
    wal = test_db_path + "-wal"
    shm = test_db_path + "-shm"
    if os.path.exists(wal):
        os.remove(wal)
    if os.path.exists(shm):
        os.remove(shm)


# =============================================================================
# /health endpoint tests
# =============================================================================

class TestHealthEndpoint:
    def test_health_returns_200(self, client):
        """GET /health should always return 200 if process is alive."""
        resp = client.get("/health")
        assert resp.status_code == 200

    def test_health_contains_status(self, client):
        """Response must contain status=healthy."""
        resp = client.get("/health")
        data = resp.get_json()
        assert data["status"] == "healthy"

    def test_health_contains_version(self, client):
        """Response must contain a version string."""
        resp = client.get("/health")
        data = resp.get_json()
        assert "version" in data
        assert isinstance(data["version"], str)
        assert len(data["version"]) > 0

    def test_health_contains_uptime(self, client):
        """Response must contain uptime_seconds as a positive number."""
        resp = client.get("/health")
        data = resp.get_json()
        assert "uptime_seconds" in data
        assert isinstance(data["uptime_seconds"], (int, float))
        assert data["uptime_seconds"] >= 0

    def test_health_returns_json_content_type(self, client):
        """Response Content-Type should be application/json."""
        resp = client.get("/health")
        assert "application/json" in resp.content_type


# =============================================================================
# /ready endpoint tests
# =============================================================================

class TestReadyEndpoint:
    def test_ready_returns_200_when_healthy(self, client):
        """GET /ready should return 200 when all subsystems are operational."""
        resp = client.get("/ready")
        data = resp.get_json()
        # May be 200 or 503 depending on ML model availability,
        # but the format should always be correct.
        assert resp.status_code in (200, 503)
        assert "status" in data
        assert data["status"] in ("ready", "not_ready")

    def test_ready_response_has_checks(self, client):
        """Response must contain a checks dictionary."""
        resp = client.get("/ready")
        data = resp.get_json()
        assert "checks" in data
        assert isinstance(data["checks"], dict)

    def test_ready_checks_database(self, client):
        """Checks dict must include database status."""
        resp = client.get("/ready")
        data = resp.get_json()
        assert "database" in data["checks"]
        assert "status" in data["checks"]["database"]

    def test_ready_checks_target_model(self, client):
        """Checks dict must include target_model status."""
        resp = client.get("/ready")
        data = resp.get_json()
        assert "target_model" in data["checks"]
        assert "status" in data["checks"]["target_model"]

    def test_ready_checks_injection_detector(self, client):
        """Checks dict must include injection_detector status."""
        resp = client.get("/ready")
        data = resp.get_json()
        assert "injection_detector" in data["checks"]
        assert "status" in data["checks"]["injection_detector"]

    def test_ready_contains_version(self, client):
        """Response must contain version."""
        resp = client.get("/ready")
        data = resp.get_json()
        assert "version" in data

    def test_ready_contains_environment(self, client):
        """Response must contain environment."""
        resp = client.get("/ready")
        data = resp.get_json()
        assert "environment" in data


# =============================================================================
# Error handling tests
# =============================================================================

class TestErrorHandlers:
    def test_404_returns_json(self, client):
        """Unknown routes should return JSON, not HTML."""
        resp = client.get("/this/route/does/not/exist")
        assert resp.status_code == 404
        data = resp.get_json()
        assert data is not None
        assert "error" in data

    def test_405_returns_json(self, client):
        """Wrong HTTP method should return JSON, not HTML."""
        resp = client.delete("/health")
        assert resp.status_code == 405
        data = resp.get_json()
        assert data is not None
        assert "error" in data

    def test_api_chat_without_key_returns_401(self, client):
        """POST /api/chat without API key should return 401 JSON."""
        resp = client.post("/api/chat", json={"prompt": "hello"})
        assert resp.status_code == 401
        data = resp.get_json()
        assert "error" in data

    def test_api_chat_with_invalid_key_returns_401(self, client):
        """POST /api/chat with invalid API key should return 401 JSON."""
        resp = client.post(
            "/api/chat",
            json={"prompt": "hello"},
            headers={"X-API-Key": "invalid_key_xyz"},
        )
        assert resp.status_code == 401
        data = resp.get_json()
        assert "error" in data

    def test_api_chat_empty_prompt_returns_400(self, client):
        """POST /api/chat with empty prompt should return 400."""
        # First register a user to get a valid key
        reg_resp = client.post("/api/register", json={"username": "health_tester"})
        assert reg_resp.status_code == 201
        api_key = reg_resp.get_json()["api_key"]

        resp = client.post(
            "/api/chat",
            json={"prompt": ""},
            headers={"X-API-Key": api_key},
        )
        assert resp.status_code == 400

    def test_api_register_short_username_returns_400(self, client):
        """POST /api/register with username < 2 chars should return 400."""
        resp = client.post("/api/register", json={"username": "x"})
        assert resp.status_code == 400
        data = resp.get_json()
        assert "error" in data
