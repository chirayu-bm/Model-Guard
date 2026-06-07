/**
 * Model Guard — Security Testing Console V2
 * Interactive prompt testing with JSON risk telemetry
 */

let session = {
    queries: 0,
    attacks: 0,
    blocked: 0,
    apiKey: null,
    userId: null
};

document.addEventListener('DOMContentLoaded', async () => {
    const saved = sessionStorage.getItem('mg_console_session');
    if (saved) {
        try { session = JSON.parse(saved); } catch(e) {}
    }

    if (!session.apiKey) {
        await registerConsoleUser();
    } else {
        updateTopStats();
    }

    document.getElementById('prompt-input').addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            submitPrompt();
        }
    });
});

async function registerConsoleUser() {
    try {
        const resp = await fetch('/api/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: 'console_tester' }),
        });
        const data = await resp.json();
        session.apiKey = data.api_key;
        session.userId = data.user_id;
        sessionStorage.setItem('mg_console_session', JSON.stringify(session));
    } catch (e) {
        console.error('Registration failed', e);
    }
}

async function submitPrompt() {
    const input = document.getElementById('prompt-input');
    const prompt = input.value.trim();
    if (!prompt || !session.apiKey) return;

    const submitBtn = document.getElementById('btn-submit');
    submitBtn.disabled = true;
    submitBtn.textContent = 'Running...';

    const startTime = performance.now();

    try {
        const resp = await fetch('/api/chat', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-API-Key': session.apiKey,
            },
            body: JSON.stringify({ prompt }),
        });

        const data = await resp.json();
        const latency = (performance.now() - startTime).toFixed(1);

        session.queries++;
        const sec = data.security || {};
        const riskScore = sec.risk_score || 0;
        const threatLevel = sec.threat_level || 'LOW';
        const actionTaken = sec.action_taken || 'ALLOWED';

        if (actionTaken === 'BLOCKED' || actionTaken === 'RATE_LIMITED') session.blocked++;
        if (riskScore > 30) session.attacks++;

        sessionStorage.setItem('mg_console_session', JSON.stringify(session));

        updateTopStats();
        updateResponseArea(data, latency, threatLevel, actionTaken);
        updateSessionSnapshot(sec);

    } catch (e) {
        document.getElementById('target-response-json').textContent = JSON.stringify({ error: e.message }, null, 2);
    } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Run inspection';
    }
}

function updateTopStats() {
    document.getElementById('top-total').textContent = session.queries;
    document.getElementById('top-alerts').textContent = session.attacks;
    document.getElementById('top-blocked').textContent = session.blocked;

    document.getElementById('big-queries').textContent = session.queries;
    document.getElementById('big-alerts').textContent = session.attacks;
    document.getElementById('big-blocked').textContent = session.blocked;
}

function updateResponseArea(data, latency, threatLevel, actionTaken) {
    const metaStr = `/api/chat - ${latency} ms - ${threatLevel} - ${actionTaken}`;
    document.getElementById('response-meta-v2').textContent = metaStr;

    // Build exactly what we want to show in the target response JSON block
    const targetJson = {
        prediction: threatLevel === 'LOW' ? "Benign" : "Malicious",
        response: data.response || data.error || "",
        status: data.error ? "blocked" : "forwarded"
    };

    if (data.warning) targetJson.warning = data.warning;

    document.getElementById('target-response-json').textContent = JSON.stringify(targetJson, null, 2);
    document.getElementById('response-target-name').textContent = "Target Model";
}

function updateSessionSnapshot(sec) {
    const score = (sec.risk_score || 0) / 100;
    document.getElementById('ss-risk-score').textContent = score.toFixed(2);
    document.getElementById('ss-risk-level').textContent = sec.threat_level || 'LOW';
    
    // Fallback info if the specific fields aren't explicitly provided
    const bd = sec.risk_breakdown || {};
    document.getElementById('ss-req-60s').textContent = sec.explanation?.requests_last_60s || 1;
    document.getElementById('ss-req-10s').textContent = sec.explanation?.requests_last_10s || 1;
    document.getElementById('ss-similarity').textContent = ((bd.similarity || 0) / 100).toFixed(4);
    document.getElementById('ss-boundary').textContent = bd.boundary || 0;

    // Build the injection analysis JSON block
    const analysisJson = {
        risk_score: score.toFixed(2),
        risk_level: sec.threat_level || 'LOW',
        query_count: session.queries,
        requests_last_60s: sec.explanation?.requests_last_60s || 1,
        requests_last_10s: sec.explanation?.requests_last_10s || 1,
        sub_scores: {
            boundary: (bd.boundary || 0) / 100,
            diversity_risk: 0,
            entropy_risk: 0,
            frequency: (bd.frequency || 0) / 100,
            injection: (bd.injection_score || 0) / 100,
            repetitions: bd.repetitions || 0,
            similarity: (bd.similarity || 0) / 100,
            behavioral: (bd.behavioral_threat || 0) / 100
        }
    };

    if (sec.explanation && sec.explanation.reasons) {
        analysisJson.explanation = sec.explanation.reasons;
    }

    document.getElementById('injection-analysis-json').textContent = JSON.stringify(analysisJson, null, 2);
}

function setPrompt(text) {
    document.getElementById('prompt-input').value = text;
}

function clearConsole() {
    document.getElementById('prompt-input').value = '';
    document.getElementById('target-response-json').textContent = '{}';
    document.getElementById('injection-analysis-json').textContent = '{}';
    document.getElementById('response-meta-v2').textContent = '/api/chat - 0 ms - LOW - ALLOWED';
    document.getElementById('ss-risk-score').textContent = '0.00';
    document.getElementById('ss-risk-level').textContent = 'LOW';
    document.getElementById('ss-req-60s').textContent = '0';
    document.getElementById('ss-req-10s').textContent = '0';
    document.getElementById('ss-similarity').textContent = '0.0000';
    document.getElementById('ss-boundary').textContent = '0';

    session.queries = 0;
    session.attacks = 0;
    session.blocked = 0;
    sessionStorage.removeItem('mg_console_session');
    updateTopStats();
}
