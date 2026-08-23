# Grafana Dashboard Documentation

Model Guard comes with a pre-configured Grafana dashboard that provides operational observability and security insights based on the Prometheus metrics.

## 1. Import Instructions

To use the dashboard, follow these steps:

1. Copy the `grafana/dashboards/model-guard-dashboard.json` file.
2. In your Grafana UI, hover over the **Dashboards** icon on the left sidebar and click **Import**.
3. Paste the contents of the JSON file into the "Import via panel json" text box.
4. Click **Load**.
5. Select your configured Prometheus data source in the drop-down at the bottom.
6. Click **Import**.

## 2. Prometheus Datasource Configuration

Before importing the dashboard, ensure you have connected Grafana to the Prometheus instance that is scraping Model Guard.

1. Navigate to **Connections > Data sources**.
2. Click **Add data source** and select **Prometheus**.
3. Set the HTTP URL to point to your Prometheus server (e.g., `http://prometheus:9090`).
4. Click **Save & test** and ensure the connection is successful.

## 3. Important Panels Explained

### Service Health
Uses the `modelguard_health_status` metric. It aggregates the liveness probe state. If this panel turns RED (DEGRADED), the container is struggling and may have been killed or is unreachable.

### Request Rate (RPS)
Tracks `modelguard_http_requests_total` broken down by `endpoint` and `method`. Used to understand peak load and general application usage trends.

### Error Rate (RPS)
Tracks 4xx (Client Errors) and 5xx (Server Errors). Elevated 4xx might indicate a broken client or an aggressive scan. Elevated 5xx means the Model Guard application is failing internally.

### P95 Latency & Average Latency
Displays the 95th percentile and average response times based on `modelguard_http_request_duration_seconds_bucket`. High latency might occur if the downstream LLM processing takes too long or the rate-limiter is heavily saturated.

### Security Interventions
A stacked bar chart showing the actions taken by the Mitigation Engine (e.g., ALLOWED, BLOCKED, DECEPTION). Helps quickly visualize if an attack is actively being mitigated.

### Risk Score / Injection Score Distribution
Heatmaps visualizing the spread of user risk and prompt injection confidence over time. Darker/hotter spots indicate a higher concentration of requests scoring in that bucket.

## 4. Troubleshooting Scenarios

- **DDoS / High Volume Attack**: 
  - *Symptom*: Request Rate spikes; Latency (P95) increases; Security Interventions show a massive spike in `RATE_LIMITED` actions.
  - *Action*: Confirm the attack vector in the Risk Score heatmap. Ensure external WAFs are absorbing the hit if Model Guard becomes saturated.

- **Application Outage**:
  - *Symptom*: Service Health shows DEGRADED; Error Rate (5xx) spikes; Request Rate drops to 0.
  - *Action*: Check the application logs. Ensure the SQLite database path is writable. Verify connectivity to the backend LLM (Ollama).

- **High False Positives (Legitimate Traffic Blocked)**:
  - *Symptom*: Security Interventions shows high `BLOCKED` actions, but the Injection Score heatmap shows the majority of requests are in the lower buckets (< 0.5).
  - *Action*: This indicates that users are getting blocked due to Reputational Risk rather than active Injection Confidence. Consider reviewing the Reputation Engine decay rates or the overall threshold matrix.
