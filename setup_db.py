"""
Model Guard — Database Setup

Initialize the SQLite database with all required tables.
Run this script to create/reset the database.
"""

import sqlite3
import os
import sys

from config import DATABASE_PATH


SQL_SCHEMA = """
-- User accounts
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    api_key TEXT UNIQUE NOT NULL,
    created_at REAL NOT NULL,
    total_requests INTEGER DEFAULT 0,
    total_blocked INTEGER DEFAULT 0,
    trust_score REAL DEFAULT 70.0,
    current_risk REAL DEFAULT 0.0,
    threat_level TEXT DEFAULT 'LOW',
    status TEXT DEFAULT 'active'
);

-- Every API request
CREATE TABLE IF NOT EXISTS request_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    timestamp REAL NOT NULL,
    prompt TEXT NOT NULL,
    risk_score REAL,
    threat_level TEXT,
    injection_score REAL,
    injection_category TEXT,
    campaign_id TEXT,
    action_taken TEXT,
    risk_breakdown TEXT,
    response_time_ms REAL,
    FOREIGN KEY (user_id) REFERENCES users(user_id)
);

-- Security events
CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    timestamp REAL NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    threat_level TEXT NOT NULL,
    attack_category TEXT,
    campaign_type TEXT,
    details TEXT,
    risk_score REAL,
    is_false_positive INTEGER DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(user_id)
);

-- Detected attack campaigns
CREATE TABLE IF NOT EXISTS attack_campaigns (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    campaign_type TEXT NOT NULL,
    detected_at REAL NOT NULL,
    first_query_at REAL NOT NULL,
    last_query_at REAL NOT NULL,
    involved_request_ids TEXT NOT NULL,
    sequence_length INTEGER NOT NULL,
    confidence REAL NOT NULL,
    risk_amplifier REAL NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(user_id)
);

-- Reputation change log
CREATE TABLE IF NOT EXISTS reputation_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    timestamp REAL NOT NULL,
    old_score REAL,
    new_score REAL,
    reason TEXT,
    FOREIGN KEY (user_id) REFERENCES users(user_id)
);

-- Daily aggregated stats
CREATE TABLE IF NOT EXISTS daily_stats (
    date TEXT PRIMARY KEY,
    total_requests INTEGER DEFAULT 0,
    total_blocked INTEGER DEFAULT 0,
    injection_attempts INTEGER DEFAULT 0,
    campaigns_detected INTEGER DEFAULT 0,
    unique_users INTEGER DEFAULT 0,
    avg_risk_score REAL DEFAULT 0.0,
    avg_threat_level TEXT DEFAULT 'LOW'
);

-- Generated reports
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    generated_at REAL NOT NULL,
    report_type TEXT NOT NULL,
    parameters TEXT,
    file_path TEXT NOT NULL
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_request_log_user ON request_log(user_id);
CREATE INDEX IF NOT EXISTS idx_request_log_timestamp ON request_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_request_log_threat ON request_log(threat_level);
CREATE INDEX IF NOT EXISTS idx_security_events_user ON security_events(user_id);
CREATE INDEX IF NOT EXISTS idx_security_events_timestamp ON security_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_campaigns_user ON attack_campaigns(user_id);
CREATE INDEX IF NOT EXISTS idx_reputation_user ON reputation_log(user_id);
"""


def setup_database(db_path=None, reset=False):
    """Initialize the database with the schema."""
    path = db_path or DATABASE_PATH

    if reset and os.path.exists(path):
        os.remove(path)
        print(f"[RESET] Removed existing database: {path}")

    # Ensure directory exists
    db_dir = os.path.dirname(path)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    conn = sqlite3.connect(path)
    conn.executescript(SQL_SCHEMA)
    conn.close()

    print(f"[OK] Database initialized: {path}")
    return path


if __name__ == "__main__":
    reset = "--reset" in sys.argv
    if reset:
        confirm = input("This will DELETE all existing data. Continue? (y/N): ")
        if confirm.lower() != "y":
            print("Aborted.")
            sys.exit(0)

    setup_database(reset=reset)
    print("[OK] Model Guard database is ready.")
