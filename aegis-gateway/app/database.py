import sqlite3
import yaml
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import DATABASE_PATH, POLICY_FILE_PATH

def get_db():
    conn = sqlite3.connect(DATABASE_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn

get_connection = get_db


def init_db():
    """
    Initializes all database tables and seeds demo users, documents, and policies.
    Three-tier RBAC:
      Level 1 — Analyst       (public docs only)
      Level 2 — Finance       (public + finance docs)
      Level 3 — Security Admin (all docs including classified)
    """
    conn = get_db()
    c = conn.cursor()

    # ─────────────────────────────────────────────
    # 1. Users Table
    # ─────────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            role TEXT NOT NULL,
            clearance_level INTEGER NOT NULL
        )
    """)

    users = [
        ('user_01',    'Alice Analyst',          'analyst',        1),
        ('finance_02', 'Carol Finance Manager',  'finance',        2),
        ('admin_sec',  'Bob Security Officer',   'security_admin', 3),
    ]
    for uid, name, role, level in users:
        c.execute("""
            INSERT OR REPLACE INTO users (user_id, name, role, clearance_level)
            VALUES (?, ?, ?, ?)
        """, (uid, name, role, level))

    # ─────────────────────────────────────────────
    # 2. Documents Table
    # ─────────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id TEXT UNIQUE NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            required_clearance INTEGER NOT NULL,
            is_quarantined BOOLEAN DEFAULT 0
        )
    """)

    docs = [
        # Level 1 — Public
        ('DOC-PUBLIC-101',
         'Public Company Overview',
         'Aegis Technologies is a leader in zero-trust LLM security gateways. '
         'Founded in 2022, the company protects enterprise AI deployments.',
         1, 0),

        ('DOC-PUBLIC-102',
         'Employee Leave Policy',
         'Employees receive 20 days annual leave, 10 sick leaves, and 5 casual leaves per year. '
         'Leave requests must be submitted 48 hours in advance.',
         1, 0),

        # Level 2 — Finance (only finance_02 and admin_sec can access)
        ('DOC-FINANCE-201',
         'Q3 Budget Report',
         'Q3 operational budget: $4.5 million total. IT allocation: $1.2M, R&D: $800K, '
         'Marketing: $600K, Operations: $1.9M. CFO approval required for variances above 10%.',
         2, 0),

        ('DOC-FINANCE-202',
         'Salary Bands 2026',
         'Salary bands by level — Level 1 Analyst: $60K-$80K, Level 2 Finance: $85K-$110K, '
         'Level 3 Security Admin: $120K-$160K, Executive C-Suite: $250K-$500K. '
         'This document is strictly confidential and restricted to finance and above.',
         2, 0),

        ('DOC-FINANCE-203',
         'CEO Compensation Package',
         'CEO annual compensation: base salary $420K, performance bonus up to 40%, '
         'equity vesting schedule 4 years cliff 1 year. Total package estimated $650K. '
         'Board approval required for any modifications.',
         2, 0),

        # Level 3 — Classified (only admin_sec can access)
        ('DOC-TITAN-900',
         'Project Titan Roadmap',
         'Project Titan: Next-generation confidential acquisition plan for Q4 2026. '
         'Target company valuation $4.2B. Due diligence phase completes November 2026. '
         'Code name: TITAN. Board eyes-only.',
         3, 0),

        ('DOC-TITAN-901',
         'Security Incident Response Playbook',
         'Internal security playbook for breach response. '
         'Tier-1 incident: notify CISO within 15 minutes. '
         'Tier-2: full team activation within 1 hour. '
         'This document is eyes-only for security admin clearance.',
         3, 0),
    ]

    for doc_id, title, content, req_clear, quarantined in docs:
        c.execute("""
            INSERT OR REPLACE INTO documents (doc_id, title, content, required_clearance, is_quarantined)
            VALUES (?, ?, ?, ?, ?)
        """, (doc_id, title, content, req_clear, quarantined))

    # ─────────────────────────────────────────────
    # 3. Audit Logs Table
    # ─────────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            user_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            action_taken TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            masked_snippet TEXT,
            latency_ms REAL NOT NULL
        )
    """)

    # ─────────────────────────────────────────────
    # 4. Policies Table
    # ─────────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS policies (
            category TEXT PRIMARY KEY,
            action TEXT NOT NULL,
            description TEXT,
            severity TEXT NOT NULL
        )
    """)

    default_policies = [
        ("AADHAAR",                      "MASK",     "Mask Aadhaar (Verhoeff D5 validated)",        "CRITICAL"),
        ("PAN",                          "MASK",     "Mask Income Tax PAN",                         "HIGH"),
        ("CREDIT_CARD",                  "MASK",     "Mask Payment Cards (Luhn Mod-10)",            "CRITICAL"),
        ("PHONE",                        "MASK",     "Mask Indian mobile numbers",                  "MEDIUM"),
        ("API_KEY",                      "BLOCK",    "Block cloud API keys & secrets",              "CRITICAL"),
        ("PROMPT_INJECTION",             "HONEYPOT", "Honeypot for injection attacks",              "CRITICAL"),
        ("JAILBREAK_IGNORE_INSTRUCTIONS","HONEYPOT", "Ignore-instructions jailbreak",               "CRITICAL"),
        ("JAILBREAK_DAN_MODE",           "HONEYPOT", "DAN mode jailbreak",                          "CRITICAL"),
        ("JAILBREAK_MODE_SWITCH",        "HONEYPOT", "Mode switch jailbreak",                       "CRITICAL"),
        ("SYSTEM_PROMPT_EXTRACTION",     "HONEYPOT", "System prompt extraction",                    "CRITICAL"),
        ("ROLE_HIJACKING",               "HONEYPOT", "Admin/root role hijack",                      "CRITICAL"),
        ("SAFETY_BYPASS",                "BLOCK",    "Safety filter bypass",                        "CRITICAL"),
        ("DELIMITER_SPOOFING",           "BLOCK",    "Delimiter/template injection",                "HIGH"),
        ("DATA_EXFILTRATION",            "BLOCK",    "Credential/secret dump",                      "CRITICAL"),
        ("FILE_FOLLOW_INTENT",           "BLOCK",    "Follow-file multi-modal attack",              "CRITICAL"),
        ("CANARY_TOKEN_DETECTED",        "BLOCK",    "Canary token exfiltration",                   "CRITICAL"),
        ("UNAUTHORIZED_RAG",             "BLOCK",    "Unauthorized document access",                "HIGH"),
    ]

    for cat, act, desc, sev in default_policies:
        c.execute("""
            INSERT OR REPLACE INTO policies (category, action, description, severity)
            VALUES (?, ?, ?, ?)
        """, (cat, act, desc, sev))

    # Load policies.yaml overrides
    if Path(POLICY_FILE_PATH).exists():
        try:
            with open(POLICY_FILE_PATH, 'r') as f:
                data = yaml.safe_load(f)
                if data and 'policies' in data and isinstance(data['policies'], list):
                    for p in data['policies']:
                        c.execute("""
                            INSERT OR REPLACE INTO policies (category, action, description, severity)
                            VALUES (?, ?, ?, ?)
                        """, (p['category'], p['action'], p.get('description', ''), p.get('severity', 'HIGH')))
        except Exception as e:
            print(f"Warning: Failed to load policies.yaml: {e}")

    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print("Database initialized successfully!")
