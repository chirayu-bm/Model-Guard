"""
Model Guard — Configuration & Environment Tests

Verifies config loading, environment variable overrides, and version file.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# =============================================================================
# Version File
# =============================================================================

@pytest.mark.unit
class TestVersionFile:
    """Verify VERSION file is present and valid."""

    def test_version_file_exists(self):
        version_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "VERSION"
        )
        assert os.path.exists(version_path), "VERSION file must exist"

    def test_version_is_semver(self):
        import config
        parts = config.APP_VERSION.split(".")
        assert len(parts) == 3, f"Version '{config.APP_VERSION}' is not semver (major.minor.patch)"
        for part in parts:
            assert part.isdigit(), f"Version part '{part}' is not numeric"


# =============================================================================
# Config Defaults
# =============================================================================

@pytest.mark.unit
class TestConfigDefaults:
    """Verify configuration has correct default values and structures."""

    def test_risk_weights_sum_to_one(self):
        import config
        total = sum(config.RISK_WEIGHTS.values())
        assert abs(total - 1.0) < 0.01, f"Risk weights sum to {total}, expected 1.0"

    def test_threat_level_thresholds_cover_0_to_100(self):
        import config
        assert config.THREAT_LEVELS["LOW"]["min"] == 0
        assert config.THREAT_LEVELS["CRITICAL"]["max"] == 100

    def test_threat_levels_no_gaps(self):
        import config
        levels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        for i in range(len(levels) - 1):
            current_max = config.THREAT_LEVELS[levels[i]]["max"]
            next_min = config.THREAT_LEVELS[levels[i + 1]]["min"]
            assert next_min == current_max + 1, \
                f"Gap between {levels[i]} (max={current_max}) and {levels[i+1]} (min={next_min})"

    def test_behavioral_config_has_required_keys(self):
        import config
        required = ["frequency_window_seconds", "similarity_window_queries",
                     "similarity_threshold", "frequency_baseline_rpm"]
        for key in required:
            assert key in config.BEHAVIORAL_CONFIG, f"Missing BEHAVIORAL_CONFIG key: {key}"

    def test_injection_config_has_required_keys(self):
        import config
        required = ["model_name", "use_ml_model", "ml_confidence_threshold"]
        for key in required:
            assert key in config.INJECTION_CONFIG, f"Missing INJECTION_CONFIG key: {key}"

    def test_mitigation_config_has_required_keys(self):
        import config
        required = ["medium_warning_message", "critical_suspension_seconds",
                     "auto_escalation_count", "auto_escalation_window_seconds"]
        for key in required:
            assert key in config.MITIGATION_CONFIG, f"Missing MITIGATION_CONFIG key: {key}"

    def test_campaign_amplifiers_positive(self):
        import config
        for name, amp in config.CAMPAIGN_AMPLIFIERS.items():
            assert amp >= 1.0, f"Campaign amplifier '{name}' = {amp}, expected >= 1.0"

    def test_max_prompt_length_reasonable(self):
        import config
        assert config.MAX_PROMPT_LENGTH >= 1000
        assert config.MAX_PROMPT_LENGTH <= 100000

    def test_api_key_length_reasonable(self):
        import config
        assert config.API_KEY_LENGTH >= 16


# =============================================================================
# .env.example File
# =============================================================================

@pytest.mark.unit
class TestEnvExample:
    """Verify .env.example is present and documents key variables."""

    def test_env_example_exists(self):
        env_example = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            ".env.example"
        )
        assert os.path.exists(env_example), ".env.example must exist"

    def test_env_example_documents_key_vars(self):
        env_example = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            ".env.example"
        )
        content = open(env_example).read()
        required_vars = ["APP_ENV", "FLASK_PORT", "SECRET_KEY",
                         "LOG_LEVEL", "DATABASE_PATH"]
        for var in required_vars:
            assert var in content, f".env.example missing documentation for {var}"

    def test_env_example_no_real_secrets(self):
        env_example = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            ".env.example"
        )
        content = open(env_example).read()
        # Should not contain anything that looks like a real secret
        assert "sk-" not in content  # No OpenAI-style keys
        assert "ghp_" not in content  # No GitHub tokens
