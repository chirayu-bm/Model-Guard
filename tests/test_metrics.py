import pytest
from app import app
from prometheus_client import REGISTRY

@pytest.fixture
def client():
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client

def test_metrics_endpoint_exists(client):
    """Test that the /metrics endpoint returns a 200 and text/plain content type."""
    response = client.get('/metrics')
    assert response.status_code == 200
    assert 'text/plain' in response.content_type
    assert b'modelguard_http_requests_total' in response.data

import re

def get_metric_value(text, metric_name, labels):
    # Regex to match: metric_name{label1="val1",label2="val2",...} value
    # Simple search for the specific health endpoint
    for line in text.decode('utf-8').splitlines():
        if line.startswith(metric_name) and 'endpoint="health"' in line and 'method="GET"' in line:
            parts = line.split('}')
            if len(parts) == 2:
                return float(parts[1].strip())
    return 0.0

def test_metrics_http_requests_counted(client):
    """Test that requests are counted by the before/after request middleware."""
    # Reset internal metrics to avoid test pollution
    before_count = get_metric_value(client.get('/metrics').data, 'modelguard_http_requests_total', {})

    # Make a request
    client.get('/health')
    
    after_count = get_metric_value(client.get('/metrics').data, 'modelguard_http_requests_total', {})

    assert after_count == before_count + 1

def test_metrics_health_gauge(client):
    """Test that the health check sets the gauge."""
    client.get('/health')
    
    gauge_val = None
    for metric in REGISTRY.collect():
        if metric.name == 'modelguard_health_status':
            for sample in metric.samples:
                gauge_val = sample.value
                
    assert gauge_val == 1.0
