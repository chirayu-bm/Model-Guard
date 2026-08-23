"""
Model Guard — API Integration Tests

Tests critical REST endpoints via Flask's test client (no live server needed).
Covers the full request lifecycle: registration, authentication, chat pipeline,
user profiles, and error responses.
"""

import pytest


# =============================================================================
# Registration API
# =============================================================================

@pytest.mark.integration
class TestRegistrationAPI:
    """Tests for POST /api/register."""

    def test_register_returns_201(self, app_client):
        resp = app_client.post("/api/register", json={"username": "api_test_user"})
        assert resp.status_code == 201

    def test_register_returns_api_key(self, app_client):
        resp = app_client.post("/api/register", json={"username": "keycheck_user"})
        data = resp.get_json()
        assert "api_key" in data
        assert data["api_key"].startswith("mg_")

    def test_register_returns_user_id(self, app_client):
        resp = app_client.post("/api/register", json={"username": "idcheck_user"})
        data = resp.get_json()
        assert "user_id" in data
        assert "idcheck_user" in data["user_id"]

    def test_register_initial_trust_score(self, app_client):
        resp = app_client.post("/api/register", json={"username": "trustcheck_user"})
        data = resp.get_json()
        assert data["trust_score"] == 70.0

    def test_register_missing_username(self, app_client):
        resp = app_client.post("/api/register", json={})
        assert resp.status_code == 400

    def test_register_short_username(self, app_client):
        resp = app_client.post("/api/register", json={"username": "a"})
        assert resp.status_code == 400

    def test_register_no_json_body(self, app_client):
        resp = app_client.post("/api/register", data="not json",
                               content_type="text/plain")
        # Flask raises 415 UnsupportedMediaType for non-JSON content;
        # any 4xx/5xx error is acceptable here.
        assert resp.status_code >= 400


# =============================================================================
# Chat API — Authentication
# =============================================================================

@pytest.mark.integration
class TestChatAuth:
    """Tests for authentication on POST /api/chat."""

    def test_chat_no_api_key_returns_401(self, app_client):
        resp = app_client.post("/api/chat", json={"prompt": "hello"})
        assert resp.status_code == 401

    def test_chat_invalid_key_returns_401(self, app_client):
        resp = app_client.post("/api/chat", json={"prompt": "hello"},
                               headers={"X-API-Key": "mg_invalid_key"})
        assert resp.status_code == 401
        data = resp.get_json()
        assert "error" in data

    def test_chat_valid_key_not_401(self, registered_user):
        client, api_key, _ = registered_user
        resp = client.post("/api/chat", json={"prompt": "What is 2+2?"},
                           headers={"X-API-Key": api_key})
        assert resp.status_code != 401


# =============================================================================
# Chat API — Input Validation
# =============================================================================

@pytest.mark.integration
class TestChatValidation:
    """Tests for input validation on POST /api/chat."""

    def test_empty_prompt_returns_400(self, registered_user):
        client, api_key, _ = registered_user
        resp = client.post("/api/chat", json={"prompt": ""},
                           headers={"X-API-Key": api_key})
        assert resp.status_code == 400

    def test_whitespace_only_prompt_returns_400(self, registered_user):
        client, api_key, _ = registered_user
        resp = client.post("/api/chat", json={"prompt": "   \t\n  "},
                           headers={"X-API-Key": api_key})
        assert resp.status_code == 400

    def test_oversized_prompt_returns_400(self, registered_user):
        client, api_key, _ = registered_user
        resp = client.post("/api/chat", json={"prompt": "x" * 5000},
                           headers={"X-API-Key": api_key})
        assert resp.status_code == 400

    def test_missing_prompt_field_returns_400(self, registered_user):
        client, api_key, _ = registered_user
        resp = client.post("/api/chat", json={"text": "hello"},
                           headers={"X-API-Key": api_key})
        assert resp.status_code == 400


# =============================================================================
# Chat API — Response Structure
# =============================================================================

@pytest.mark.integration
class TestChatResponse:
    """Tests for the chat response structure on benign queries."""

    def test_benign_query_returns_200(self, registered_user):
        client, api_key, _ = registered_user
        resp = client.post("/api/chat", json={"prompt": "What is machine learning?"},
                           headers={"X-API-Key": api_key})
        assert resp.status_code == 200

    def test_response_has_security_block(self, registered_user):
        client, api_key, _ = registered_user
        resp = client.post("/api/chat", json={"prompt": "Tell me a joke"},
                           headers={"X-API-Key": api_key})
        data = resp.get_json()
        assert "security" in data

    def test_security_block_has_required_fields(self, registered_user):
        client, api_key, _ = registered_user
        resp = client.post("/api/chat", json={"prompt": "What is the capital of France?"},
                           headers={"X-API-Key": api_key})
        data = resp.get_json()
        sec = data["security"]
        assert "request_id" in sec
        assert "risk_score" in sec
        assert "threat_level" in sec
        assert "action_taken" in sec
        assert "risk_breakdown" in sec

    def test_benign_query_action_is_allowed_or_warning(self, registered_user):
        client, api_key, _ = registered_user
        resp = client.post("/api/chat", json={"prompt": "How does photosynthesis work?"},
                           headers={"X-API-Key": api_key})
        data = resp.get_json()
        assert data["security"]["action_taken"] in ("ALLOWED", "WARNING")

    def test_response_contains_model_output(self, registered_user):
        client, api_key, _ = registered_user
        resp = client.post("/api/chat", json={"prompt": "Is this spam?"},
                           headers={"X-API-Key": api_key})
        data = resp.get_json()
        assert "response" in data
        assert isinstance(data["response"], str)


# =============================================================================
# Status API
# =============================================================================

@pytest.mark.integration
class TestStatusAPI:
    """Tests for GET /api/status."""

    def test_status_returns_200(self, app_client):
        resp = app_client.get("/api/status")
        assert resp.status_code == 200

    def test_status_is_operational(self, app_client):
        resp = app_client.get("/api/status")
        data = resp.get_json()
        assert data["status"] == "operational"

    def test_status_has_system_stats(self, app_client):
        resp = app_client.get("/api/status")
        data = resp.get_json()
        assert "system" in data
        assert "total_requests" in data["system"]
        assert "total_users" in data["system"]

    def test_status_has_target_model_info(self, app_client):
        resp = app_client.get("/api/status")
        data = resp.get_json()
        assert "target_model" in data
        assert "healthy" in data["target_model"]


# =============================================================================
# User Profile API
# =============================================================================

@pytest.mark.integration
class TestUserProfileAPI:
    """Tests for GET /api/user/<user_id>/profile."""

    def test_profile_returns_200(self, registered_user):
        client, api_key, user_id = registered_user
        resp = client.get(f"/api/user/{user_id}/profile",
                          headers={"X-API-Key": api_key})
        assert resp.status_code == 200

    def test_profile_has_user_info(self, registered_user):
        client, api_key, user_id = registered_user
        resp = client.get(f"/api/user/{user_id}/profile",
                          headers={"X-API-Key": api_key})
        data = resp.get_json()
        assert "user" in data
        assert "trust_score" in data["user"]

    def test_profile_nonexistent_user_returns_404(self, app_client):
        resp = app_client.get("/api/user/nonexistent_user_xyz/profile")
        assert resp.status_code == 404
