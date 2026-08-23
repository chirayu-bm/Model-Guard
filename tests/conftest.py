"""
Model Guard — Shared Test Fixtures

Provides reusable fixtures for database, Flask test client, and module instances.
"""

import os
import sys
import pytest

# Ensure project root is on the path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Force testing environment BEFORE any app imports
os.environ["APP_ENV"] = "testing"


# =============================================================================
# Database Fixtures
# =============================================================================

@pytest.fixture()
def test_db_path(tmp_path):
    """Return a temporary database file path."""
    return str(tmp_path / "test_model_guard.db")


@pytest.fixture()
def test_db(test_db_path):
    """Create a fresh test database and return a ThreatDatabase instance."""
    from setup_db import setup_database
    from modules.threat_db import ThreatDatabase

    setup_database(test_db_path, reset=True)
    db = ThreatDatabase(test_db_path)
    yield db

    # Cleanup
    for suffix in ("", "-wal", "-shm"):
        path = test_db_path + suffix
        if os.path.exists(path):
            os.remove(path)


@pytest.fixture()
def test_user(test_db):
    """Create a test user and return (db, user_dict, api_key)."""
    api_key = "mg_test_fixture_key_1234567890"
    user = test_db.create_user("test_fixture_user", api_key)
    return test_db, user, api_key


# =============================================================================
# Flask Test Client Fixture
# =============================================================================

@pytest.fixture(scope="module")
def app_client():
    """
    Create a Flask test client backed by a temporary test database.

    scope=module so the expensive ML model loading happens once per test file.
    """
    import tempfile
    db_fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(db_fd)  # Close fd immediately so setup_database can delete/recreate

    os.environ["DATABASE_PATH"] = db_path
    os.environ["APP_ENV"] = "testing"

    from setup_db import setup_database
    setup_database(db_path, reset=True)

    from app import app
    app.config["TESTING"] = True

    with app.test_client() as client:
        yield client

    # Cleanup
    for suffix in ("", "-wal", "-shm"):
        path = db_path + suffix
        if os.path.exists(path):
            os.remove(path)


@pytest.fixture()
def registered_user(app_client):
    """Register a user via the API and return (client, api_key, user_id)."""
    import uuid
    username = f"testuser_{uuid.uuid4().hex[:6]}"
    resp = app_client.post("/api/register", json={"username": username})
    assert resp.status_code == 201, f"Registration failed: {resp.get_json()}"
    data = resp.get_json()
    return app_client, data["api_key"], data["user_id"]


# =============================================================================
# Module Fixtures (lightweight, no app import)
# =============================================================================

@pytest.fixture()
def injection_detector_heuristic():
    """Create an InjectionDetector in heuristic-only mode (fast, no ML)."""
    import config
    config.INJECTION_CONFIG["use_ml_model"] = False
    from modules.injection_detector import InjectionDetector
    detector = InjectionDetector()
    yield detector
    # Restore default
    config.INJECTION_CONFIG["use_ml_model"] = True


@pytest.fixture()
def risk_engine():
    """Create a fresh RiskEngine instance."""
    from modules.risk_engine import RiskEngine
    return RiskEngine()


@pytest.fixture()
def mitigation_engine():
    """Create a fresh MitigationEngine instance."""
    from modules.mitigation import MitigationEngine
    return MitigationEngine()


@pytest.fixture()
def behavioral_analyzer():
    """Create a fresh BehavioralAnalyzer instance."""
    from modules.behavioral_engine import BehavioralAnalyzer
    return BehavioralAnalyzer()


@pytest.fixture()
def campaign_detector():
    """Create a fresh CampaignDetector instance."""
    from modules.campaign_detector import CampaignDetector
    return CampaignDetector()


@pytest.fixture()
def reputation_engine(test_db):
    """Create a ReputationEngine backed by a test database."""
    from modules.reputation_engine import ReputationEngine
    return ReputationEngine(test_db)
