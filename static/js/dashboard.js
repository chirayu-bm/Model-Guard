/**
 * Model Guard — Dashboard JavaScript
 * Chart.js rendering + live polling for real-time monitoring
 */

// ============================================================================
// Configuration
// ============================================================================
const API_BASE = '/dashboard/api';
const POLL_INTERVAL = 3000; // 3 seconds
const CHART_COLORS = {
    low: '#22c55e',
    medium: '#eab308',
    high: '#f97316',
    critical: '#ef4444',
    blue: '#3b82f6',
    purple: '#8b5cf6',
    cyan: '#06b6d4',
    pink: '#ec4899',
    teal: '#14b8a6',
    amber: '#f59e0b',
};

// ============================================================================
// Utility Functions
// ============================================================================
function formatTimestamp(ts) {
    if (!ts) return '—';
    const d = new Date(ts * 1000);
    return d.toLocaleTimeString('en-US', { hour12: false }) + ' ' +
           d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
}

function formatTimeAgo(ts) {
    if (!ts) return '—';
    const seconds = Math.floor(Date.now() / 1000 - ts);
    if (seconds < 60) return `${seconds}s ago`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
    return `${Math.floor(seconds / 86400)}d ago`;
}

function getThreatClass(level) {
    return (level || 'low').toLowerCase();
}

function getBadgeClass(action) {
    const map = {
        'ALLOWED': 'badge-allowed',
        'WARNING': 'badge-warning',
        'DELAYED': 'badge-delayed',
        'RATE_LIMITED': 'badge-rate_limited',
        'BLOCKED': 'badge-blocked',
    };
    return map[action] || 'badge-allowed';
}

function truncate(str, max) {
    if (!str) return '';
    return str.length > max ? str.substring(0, max) + '…' : str;
}

async function fetchJSON(url) {
    try {
        const resp = await fetch(url);
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        return await resp.json();
    } catch (e) {
        console.error('Fetch error:', url, e);
        return null;
    }
}

function getTrustColor(score) {
    if (score >= 70) return CHART_COLORS.low;
    if (score >= 40) return CHART_COLORS.medium;
    return CHART_COLORS.critical;
}

// ============================================================================
// Chart Helpers (Chart.js defaults)
// ============================================================================
function applyChartDefaults() {
    if (typeof Chart === 'undefined') return;
    Chart.defaults.color = '#94a3b8';
    Chart.defaults.borderColor = 'rgba(255,255,255,0.06)';
    Chart.defaults.font.family = "'Inter', sans-serif";
    Chart.defaults.plugins.legend.labels.usePointStyle = true;
    Chart.defaults.plugins.legend.labels.padding = 16;
}

function createDoughnutChart(canvasId, labels, data, colors) {
    const ctx = document.getElementById(canvasId);
    if (!ctx) return null;
    return new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: labels,
            datasets: [{
                data: data,
                backgroundColor: colors,
                borderWidth: 0,
                hoverOffset: 8,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '70%',
            plugins: {
                legend: { position: 'bottom', labels: { padding: 16, font: { size: 11 } } }
            }
        }
    });
}

function createBarChart(canvasId, labels, data, colors) {
    const ctx = document.getElementById(canvasId);
    if (!ctx) return null;
    return new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                data: data,
                backgroundColor: colors || CHART_COLORS.blue,
                borderRadius: 6,
                borderSkipped: false,
                maxBarThickness: 40,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.04)' } },
                x: { grid: { display: false } }
            }
        }
    });
}

function createLineChart(canvasId, labels, datasets) {
    const ctx = document.getElementById(canvasId);
    if (!ctx) return null;
    return new Chart(ctx, {
        type: 'line',
        data: { labels: labels, datasets: datasets },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            plugins: { legend: { position: 'bottom' } },
            scales: {
                y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.04)' } },
                x: { grid: { display: false } }
            },
            elements: { line: { tension: 0.4 }, point: { radius: 3, hoverRadius: 6 } }
        }
    });
}

// ============================================================================
// Overview Page
// ============================================================================
async function loadOverview() {
    applyChartDefaults();
    const stats = await fetchJSON(`${API_BASE}/stats`);
    if (!stats) return;

    // Update stat cards
    setTextIfExists('stat-total-requests', stats.total_requests || 0);
    setTextIfExists('stat-active-users', stats.active_users || 0);
    setTextIfExists('stat-security-events', stats.security_events || 0);
    setTextIfExists('stat-campaigns', stats.campaigns_detected || 0);
    setTextIfExists('stat-blocked', stats.total_blocked || 0);

    // System threat level
    const sysLevel = stats.system_threat_level || 'LOW';
    const threatEl = document.getElementById('system-threat-level');
    if (threatEl) {
        threatEl.className = `threat-badge ${getThreatClass(sysLevel)}`;
        threatEl.textContent = `${stats.system_threat_emoji || '🟢'} ${sysLevel}`;
    }

    // Threat distribution doughnut
    const dist = stats.threat_level_distribution || {};
    createDoughnutChart('chart-threat-dist',
        ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
        [dist.LOW || 0, dist.MEDIUM || 0, dist.HIGH || 0, dist.CRITICAL || 0],
        [CHART_COLORS.low, CHART_COLORS.medium, CHART_COLORS.high, CHART_COLORS.critical]
    );

    // Attack categories bar chart
    const cats = stats.attack_categories || {};
    const catLabels = Object.keys(cats);
    const catData = Object.values(cats);
    const catColors = catLabels.map((_, i) =>
        [CHART_COLORS.critical, CHART_COLORS.high, CHART_COLORS.purple,
         CHART_COLORS.blue, CHART_COLORS.cyan, CHART_COLORS.teal][i % 6]
    );
    createBarChart('chart-attack-cats', catLabels, catData, catColors);

    // Recent events table
    const events = await fetchJSON(`${API_BASE}/events?limit=15`);
    if (events) renderEventsTable('recent-events-body', events);
}

// ============================================================================
// Live Monitor Page
// ============================================================================
let liveInterval = null;

async function loadLiveMonitor() {
    applyChartDefaults();
    await refreshLiveData();
    liveInterval = setInterval(refreshLiveData, POLL_INTERVAL);
}

async function refreshLiveData() {
    const requests = await fetchJSON(`${API_BASE}/events?limit=30`);
    if (!requests) return;

    const tbody = document.getElementById('live-requests-body');
    if (!tbody) return;

    tbody.innerHTML = '';
    for (const req of requests) {
        const level = getThreatClass(req.threat_level || req.severity);
        const tr = document.createElement('tr');
        tr.className = `row-${level}`;
        tr.innerHTML = `
            <td class="timestamp">${formatTimeAgo(req.timestamp)}</td>
            <td>${req.user_id || '—'}</td>
            <td><span class="badge badge-${level}">${(req.threat_level || req.severity || 'LOW').toUpperCase()}</span></td>
            <td>${req.event_type || '—'}</td>
            <td>${req.attack_category || '—'}</td>
            <td class="risk-score ${level}">${req.risk_score != null ? Math.round(req.risk_score) : '—'}</td>
            <td>${formatTimestamp(req.timestamp)}</td>
        `;
        tbody.appendChild(tr);
    }
}

function stopLiveMonitor() {
    if (liveInterval) { clearInterval(liveInterval); liveInterval = null; }
}

// ============================================================================
// Analytics Page
// ============================================================================
async function loadAnalytics() {
    applyChartDefaults();
    const analytics = await fetchJSON(`${API_BASE}/analytics`);
    if (!analytics) return;

    // Attack category distribution
    const cats = analytics.attack_categories || {};
    const catLabels = Object.keys(cats);
    const catData = Object.values(cats);
    createBarChart('chart-attack-distribution', catLabels, catData,
        catLabels.map((_, i) =>
            [CHART_COLORS.critical, CHART_COLORS.high, CHART_COLORS.purple,
             CHART_COLORS.blue, CHART_COLORS.cyan, CHART_COLORS.teal,
             CHART_COLORS.pink, CHART_COLORS.amber][i % 8])
    );

    // Mitigation actions pie
    const actions = analytics.mitigation_actions || {};
    createDoughnutChart('chart-mitigation-actions',
        Object.keys(actions), Object.values(actions),
        [CHART_COLORS.low, CHART_COLORS.medium, CHART_COLORS.high, CHART_COLORS.critical, CHART_COLORS.blue]
    );

    // Daily trends
    const daily = analytics.daily_stats || [];
    if (daily.length > 0) {
        const dates = daily.map(d => d.date).reverse();
        const reqs = daily.map(d => d.total_requests).reverse();
        const inj = daily.map(d => d.injection_attempts).reverse();
        const blocked = daily.map(d => d.total_blocked).reverse();

        createLineChart('chart-daily-trends', dates, [
            { label: 'Total Requests', data: reqs, borderColor: CHART_COLORS.blue, backgroundColor: 'rgba(59,130,246,0.1)', fill: true },
            { label: 'Injection Attempts', data: inj, borderColor: CHART_COLORS.critical, backgroundColor: 'rgba(239,68,68,0.1)', fill: true },
            { label: 'Blocked', data: blocked, borderColor: CHART_COLORS.high, backgroundColor: 'rgba(249,115,22,0.1)', fill: true },
        ]);
    }
}

// ============================================================================
// Threat Intelligence Page
// ============================================================================
async function loadThreatIntel() {
    applyChartDefaults();
    const threats = await fetchJSON(`${API_BASE}/threats`);
    if (!threats) return;

    // Top risky users table
    const users = threats.top_risky_users || [];
    const tbody = document.getElementById('top-users-body');
    if (tbody) {
        tbody.innerHTML = '';
        for (const u of users) {
            const level = getThreatClass(u.threat_level);
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><a href="/dashboard/user/${u.user_id}">${u.user_id}</a></td>
                <td class="risk-score ${level}">${Math.round(u.current_risk)}</td>
                <td><span class="badge badge-${level}">${(u.threat_level || 'LOW').toUpperCase()}</span></td>
                <td>${Math.round(u.trust_score)}</td>
                <td>${u.total_requests}</td>
                <td>${u.total_blocked}</td>
                <td><span class="badge badge-${u.status === 'active' ? 'allowed' : 'blocked'}">${u.status}</span></td>
            `;
            tbody.appendChild(tr);
        }
    }

    // Hourly heatmap
    const heatmap = threats.hourly_heatmap || {};
    const hours = Array.from({length: 24}, (_, i) => `${i}:00`);
    const heatData = hours.map((_, i) => heatmap[i] || 0);
    createBarChart('chart-hourly-heatmap', hours, heatData,
        heatData.map(v => v > 5 ? CHART_COLORS.critical : v > 2 ? CHART_COLORS.high : v > 0 ? CHART_COLORS.medium : 'rgba(255,255,255,0.05)')
    );

    // Campaigns
    const campaigns = threats.campaigns || [];
    const cBody = document.getElementById('campaigns-body');
    if (cBody) {
        cBody.innerHTML = '';
        for (const c of campaigns) {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>${c.campaign_type}</td>
                <td><a href="/dashboard/user/${c.user_id}">${c.user_id}</a></td>
                <td>${c.sequence_length}</td>
                <td>${(c.confidence * 100).toFixed(0)}%</td>
                <td>×${c.risk_amplifier.toFixed(1)}</td>
                <td class="timestamp">${formatTimestamp(c.detected_at)}</td>
            `;
            cBody.appendChild(tr);
        }
    }
}

// ============================================================================
// User Investigation Page
// ============================================================================
async function loadUserInvestigation(userId) {
    applyChartDefaults();
    const data = await fetchJSON(`${API_BASE}/user/${userId}/history`);
    if (!data) return;

    // Risk score evolution line chart
    const history = (data.request_history || []).reverse();
    if (history.length > 0) {
        const labels = history.map(r => formatTimeAgo(r.timestamp));
        const scores = history.map(r => r.risk_score || 0);
        createLineChart('chart-risk-evolution', labels, [{
            label: 'Risk Score',
            data: scores,
            borderColor: CHART_COLORS.critical,
            backgroundColor: 'rgba(239,68,68,0.1)',
            fill: true,
        }]);
    }

    // Reputation history
    const repHistory = data.reputation_history || [];
    if (repHistory.length > 0) {
        const repLabels = repHistory.map(r => formatTimeAgo(r.timestamp)).reverse();
        const repScores = repHistory.map(r => r.new_score).reverse();
        createLineChart('chart-trust-evolution', repLabels, [{
            label: 'Trust Score',
            data: repScores,
            borderColor: CHART_COLORS.low,
            backgroundColor: 'rgba(34,197,94,0.1)',
            fill: true,
        }]);
    }

    // Request history table
    const reqBody = document.getElementById('user-requests-body');
    if (reqBody) {
        reqBody.innerHTML = '';
        for (const r of (data.request_history || [])) {
            const level = getThreatClass(r.threat_level);
            const tr = document.createElement('tr');
            tr.className = `row-${level}`;
            tr.innerHTML = `
                <td class="timestamp">${formatTimeAgo(r.timestamp)}</td>
                <td class="prompt-preview">${truncate(r.prompt, 50)}</td>
                <td class="risk-score ${level}">${Math.round(r.risk_score || 0)}</td>
                <td><span class="badge badge-${level}">${(r.threat_level || 'LOW')}</span></td>
                <td>${r.injection_category || '—'}</td>
                <td><span class="badge ${getBadgeClass(r.action_taken)}">${r.action_taken || '—'}</span></td>
            `;
            reqBody.appendChild(tr);
        }
    }

    // Security events table
    const evBody = document.getElementById('user-events-body');
    if (evBody) {
        renderEventsTable('user-events-body', data.security_events || []);
    }
}

// ============================================================================
// Timeline Page
// ============================================================================
async function loadTimeline() {
    const events = await fetchJSON(`${API_BASE}/events?limit=100`);
    if (!events) return;
    renderEventsTable('timeline-events-body', events);
}

// ============================================================================
// Shared Render Helpers
// ============================================================================
function renderEventsTable(tbodyId, events) {
    const tbody = document.getElementById(tbodyId);
    if (!tbody) return;
    tbody.innerHTML = '';
    for (const ev of events) {
        const level = getThreatClass(ev.threat_level || ev.severity);
        const tr = document.createElement('tr');
        tr.className = `row-${level}`;
        tr.innerHTML = `
            <td class="timestamp">${formatTimeAgo(ev.timestamp)}</td>
            <td>${ev.user_id || '—'}</td>
            <td>${ev.event_type || '—'}</td>
            <td><span class="badge badge-${level}">${(ev.threat_level || ev.severity || 'LOW').toUpperCase()}</span></td>
            <td>${ev.attack_category || ev.campaign_type || '—'}</td>
            <td class="risk-score ${level}">${ev.risk_score != null ? Math.round(ev.risk_score) : '—'}</td>
        `;
        tbody.appendChild(tr);
    }
}

function setTextIfExists(id, text) {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
}
