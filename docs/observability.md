# Model Guard Observability (Prometheus)

This document describes the observability features built into Model Guard to facilitate operational and security monitoring via Prometheus.

## Overview

Model Guard exposes a Prometheus-compatible metrics endpoint at `/metrics`. This endpoint tracks both standard operational metrics (like request throughput and latency) as well as domain-specific security metrics (like mitigation actions taken, risk scores, and injection confidence scores).

### Privacy & Cardinality

To ensure that sensitive data does not leak into monitoring systems and to avoid cardinality explosion (which can degrade Prometheus performance):
- **No PII or Sensitive Data**: User prompts, IP addresses, user IDs, and API keys are **never** included as metric labels.
- **Low Cardinality Labels**: Labels are constrained to broad categories like `method`, `endpoint`, `status`, `action`, and `threat_level`.

## Exposed Metrics

### 1. HTTP / System Metrics

| Metric Name | Type | Labels | Description |
|---|---|---|---|
| `modelguard_http_requests_total` | Counter | `method`, `endpoint`, `status` | Total number of HTTP requests processed by the application. Useful for calculating request rates (RPS) and error rates. |
| `modelguard_http_request_duration_seconds` | Histogram | `method`, `endpoint` | Request latency distribution. Useful for calculating p50, p90, and p99 latency percentiles. |
| `modelguard_health_status` | Gauge | None | Indicates application health (1 = healthy, 0 = degraded/down). Updated automatically when liveness/readiness probes are hit. |

### 2. Security Processing Metrics

| Metric Name | Type | Labels | Description |
|---|---|---|---|
| `modelguard_security_actions_total` | Counter | `action`, `threat_level` | Total security actions taken by the Mitigation Engine (e.g., `ALLOWED`, `BLOCKED`, `RATE_LIMITED`). |
| `modelguard_injection_score_distribution` | Histogram | None | Distribution of prompt injection confidence scores (from 0.0 to 1.0). Provides a macro view of the AI attack landscape. |
| `modelguard_risk_score_distribution` | Histogram | None | Distribution of evaluated user risk scores (from 0 to 100). |

## Integration

### Scraping with Prometheus

Add the following job to your `prometheus.yml` to start scraping Model Guard:

```yaml
scrape_configs:
  - job_name: 'model-guard'
    scrape_interval: 15s
    metrics_path: '/metrics'
    static_configs:
      - targets: ['localhost:5000'] # Update with your deployed Model Guard hostname/IP
```

If deployed on Kubernetes, you can use standard Prometheus operator annotations on the Model Guard Service or Pod:

```yaml
metadata:
  annotations:
    prometheus.io/scrape: "true"
    prometheus.io/path: "/metrics"
    prometheus.io/port: "5000"
```

## Testing

The metrics implementation is covered by automated tests. You can run them using:
```bash
python -m pytest tests/test_metrics.py
```
