/**
 * Model Guard — Extraction Evaluation Dashboard
 * Runs the extraction evaluation via API and visualizes results
 */

let accuracyChart = null;
let detectionChart = null;

document.addEventListener('DOMContentLoaded', () => {
    // Charts will be initialized when results arrive
    loadLatestEvaluation();
});

async function loadLatestEvaluation() {
    const btn = document.getElementById('btn-run-eval');
    btn.disabled = true;
    btn.textContent = '⏳ Running...';
    btn.textContent = '🔄 Loading...';
    
    document.getElementById('eval-results').classList.add('hidden');
    document.getElementById('verdict-banner').classList.add('hidden');
    appendLog('Fetching latest CLI evaluation report...', 'info');

    try {
        const resp = await fetch('/dashboard/api/extraction/latest');
        if (!resp.ok) {
            const err = await resp.json();
            throw new Error(err.error || `HTTP ${resp.status}`);
        }
        
        const data = await resp.json();
        appendLog('Report loaded successfully.', 'success');
        
        displayResults(data);
        updateStatusIndicator('success', 'Evaluation complete');
        appendLog('Evaluation complete!', 'success');

    } catch (e) {
        appendLog('Request failed: ' + e.message, 'error');
        updateStatusIndicator('error', 'Request failed');
    } finally {
        btn.disabled = false;
        btn.textContent = '▶️ Run Extraction Evaluation';
    }
}

function displayResults(data) {
    const metrics = data.metrics || {};
    const risk = data.risk_scores || {};

    // Show results section
    document.getElementById('eval-results').classList.remove('hidden');
    updateProgress(100, 'Complete');

    // Stat cards
    document.getElementById('stat-original-acc').textContent = pct(metrics.original_accuracy);
    document.getElementById('stat-clone-no').textContent = pct(metrics.clone_accuracy_no_protection);
    document.getElementById('stat-clone-yes').textContent = pct(metrics.clone_accuracy_with_protection);
    document.getElementById('stat-acc-drop').textContent = pct(metrics.accuracy_drop);

    // Color the accuracy drop
    const dropEl = document.getElementById('stat-acc-drop');
    if (metrics.accuracy_drop >= 0.15) {
        dropEl.style.color = '#22c55e';
    } else if (metrics.accuracy_drop >= 0.05) {
        dropEl.style.color = '#eab308';
    } else {
        dropEl.style.color = '#ef4444';
    }

    // Verdict
    const verdictBanner = document.getElementById('verdict-banner');
    verdictBanner.classList.remove('hidden');
    document.getElementById('verdict-symbol').textContent = metrics.verdict_symbol || '';
    document.getElementById('verdict-text').textContent = metrics.verdict || '';

    if (metrics.accuracy_drop >= 0.15) {
        verdictBanner.className = 'verdict-banner verdict-strong';
    } else if (metrics.accuracy_drop >= 0.05) {
        verdictBanner.className = 'verdict-banner verdict-moderate';
    } else {
        verdictBanner.className = 'verdict-banner verdict-weak';
    }

    // Details
    document.getElementById('detail-total-queries').textContent = metrics.total_queries || 0;
    document.getElementById('detail-detected').textContent = metrics.detected_queries || 0;
    document.getElementById('detail-suppressed').textContent = metrics.suppressed_queries || 0;
    document.getElementById('detail-detection-rate').textContent = (metrics.detection_rate || 0).toFixed(1) + '%';
    document.getElementById('detail-suppression-rate').textContent = (metrics.suppression_rate || 0).toFixed(1) + '%';
    document.getElementById('detail-acc-drop').textContent = pct(metrics.accuracy_drop);

    // Risk bars
    setExtBar('similarity', risk.similarity_score);
    setExtBar('boundary', risk.boundary_probing_score);
    setExtBar('harvest', risk.confidence_harvesting_score);
    setExtBar('systematic', risk.systematic_querying_score);

    const overallEl = document.getElementById('ext-overall-risk');
    const riskLevel = risk.overall_risk || 'LOW';
    overallEl.textContent = riskLevel;
    overallEl.className = 'badge badge-' + riskLevel.toLowerCase();

    // Charts
    renderAccuracyChart(metrics);
    renderDetectionChart(metrics);

    // Log details
    appendLog(`Original accuracy: ${pct(metrics.original_accuracy)}`, 'info');
    appendLog(`Clone (no protection): ${pct(metrics.clone_accuracy_no_protection)}`, 'info');
    appendLog(`Clone (with protection): ${pct(metrics.clone_accuracy_with_protection)}`, 'info');
    appendLog(`Detection rate: ${(metrics.detection_rate || 0).toFixed(1)}%`, 'info');
    appendLog(`Suppression rate: ${(metrics.suppression_rate || 0).toFixed(1)}%`, 'info');
    appendLog(`Accuracy drop: ${pct(metrics.accuracy_drop)}`, 'success');
    appendLog(`Verdict: ${metrics.verdict_symbol} ${metrics.verdict}`, 'success');
}

function renderAccuracyChart(metrics) {
    const ctx = document.getElementById('accuracy-chart');
    if (accuracyChart) accuracyChart.destroy();

    accuracyChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: ['Original Model', 'Clone (No Protection)', 'Clone (With Protection)'],
            datasets: [{
                label: 'Accuracy',
                data: [
                    (metrics.original_accuracy || 0) * 100,
                    (metrics.clone_accuracy_no_protection || 0) * 100,
                    (metrics.clone_accuracy_with_protection || 0) * 100,
                ],
                backgroundColor: [
                    'rgba(59, 130, 246, 0.7)',
                    'rgba(239, 68, 68, 0.7)',
                    'rgba(34, 197, 94, 0.7)',
                ],
                borderColor: ['#3b82f6', '#ef4444', '#22c55e'],
                borderWidth: 2,
                borderRadius: 8,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
            },
            scales: {
                y: {
                    min: 0, max: 100,
                    grid: { color: 'rgba(255,255,255,0.04)' },
                    ticks: {
                        color: '#64748b',
                        callback: v => v + '%',
                    },
                },
                x: {
                    grid: { display: false },
                    ticks: { color: '#94a3b8', font: { size: 11 } },
                },
            },
        },
    });
}

function renderDetectionChart(metrics) {
    const ctx = document.getElementById('detection-chart');
    if (detectionChart) detectionChart.destroy();

    const total = metrics.total_queries || 1;
    const detected = metrics.detected_queries || 0;
    const suppressed = metrics.suppressed_queries || 0;
    const passed = total - detected;

    detectionChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Detected & Suppressed', 'Detected & Degraded', 'Undetected'],
            datasets: [{
                data: [suppressed, detected - suppressed, passed],
                backgroundColor: [
                    'rgba(34, 197, 94, 0.7)',
                    'rgba(234, 179, 8, 0.7)',
                    'rgba(239, 68, 68, 0.5)',
                ],
                borderColor: ['#22c55e', '#eab308', '#ef4444'],
                borderWidth: 2,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: { color: '#94a3b8', padding: 16 },
                },
            },
        },
    });
}

// ── Helpers ────────────────────────────────────────────────────────
function pct(v) {
    if (v === undefined || v === null) return '—';
    return (v * 100).toFixed(1) + '%';
}

function setExtBar(name, value) {
    const v = Math.round(value || 0);
    const bar = document.getElementById('ext-bar-' + name);
    const val = document.getElementById('ext-val-' + name);
    if (bar) bar.style.width = Math.min(v, 100) + '%';
    if (val) val.textContent = v;
}

function updateProgress(pct, text) {
    document.getElementById('eval-progress-fill').style.width = pct + '%';
    document.getElementById('eval-step-text').textContent = text;
    document.getElementById('eval-step-counter').textContent = Math.round(pct / 14.3) + ' / 7';
}

function updateStatusIndicator(status, text) {
    const dot = document.getElementById('eval-status-dot');
    const label = document.getElementById('eval-status-text');
    if (dot) dot.className = 'eval-status-dot ' + status;
    if (label) label.textContent = text;
}

function appendLog(message, type) {
    const log = document.getElementById('eval-log');
    const entry = document.createElement('div');
    entry.className = 'eval-log-entry ' + (type || 'info');
    const time = new Date().toLocaleTimeString();
    entry.textContent = `[${time}] ${message}`;
    log.appendChild(entry);
    log.scrollTop = log.scrollHeight;
}

function clearEvalLog() {
    document.getElementById('eval-log').innerHTML = '';
}
