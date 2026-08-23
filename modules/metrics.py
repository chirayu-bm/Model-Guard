"""
Prometheus metrics definitions for Model Guard.

This module centralizes the metrics registry and exposed metrics to avoid
circular imports and keep cardinality constrained.
"""

from prometheus_client import Counter, Histogram, Gauge, REGISTRY

# ---------------------------------------------------------------------------
# HTTP / System Metrics
# ---------------------------------------------------------------------------

http_requests_total = Counter(
    "modelguard_http_requests_total",
    "Total HTTP requests received",
    ["method", "endpoint", "status"]
)

http_request_duration_seconds = Histogram(
    "modelguard_http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["method", "endpoint"]
)

health_status = Gauge(
    "modelguard_health_status",
    "Application health status (1 = healthy, 0 = degraded/down)"
)

# ---------------------------------------------------------------------------
# Security Processing Metrics
# ---------------------------------------------------------------------------

security_actions_total = Counter(
    "modelguard_security_actions_total",
    "Total security actions taken by the Mitigation Engine",
    ["action", "threat_level"]
)

injection_score_distribution = Histogram(
    "modelguard_injection_score_distribution",
    "Distribution of prompt injection confidence scores (0.0 to 1.0)",
    buckets=(0.1, 0.3, 0.5, 0.7, 0.8, 0.9, 0.95, 0.99, 1.0)
)

risk_score_distribution = Histogram(
    "modelguard_risk_score_distribution",
    "Distribution of evaluated risk scores (0 to 100)",
    buckets=(10, 30, 50, 70, 85, 95, 100)
)
