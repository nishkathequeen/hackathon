import sqlite3
from app.database import get_db

class PolicyEngine:
    """
    Dynamic Policy Engine with hardcoded fallback defaults.
    Reads action policies (MASK / BLOCK / HONEYPOT / ALLOW) from SQLite.
    """

    # Default fallback policies if DB is unavailable
    DEFAULT_POLICIES = {
        "AADHAAR": "MASK",
        "PAN": "MASK",
        "CREDIT_CARD": "MASK",
        "PHONE": "MASK",
        "API_KEY": "BLOCK",
        "PROMPT_INJECTION": "HONEYPOT",
        "JAILBREAK_IGNORE_INSTRUCTIONS": "HONEYPOT",
        "JAILBREAK_DAN_MODE": "HONEYPOT",
        "JAILBREAK_MODE_SWITCH": "HONEYPOT",
        "SYSTEM_PROMPT_EXTRACTION": "HONEYPOT",
        "ROLE_HIJACKING": "HONEYPOT",
        "SAFETY_BYPASS": "HONEYPOT",
        "DELIMITER_SPOOFING": "HONEYPOT",
        "DATA_EXFILTRATION": "BLOCK",
        "CANARY_TOKEN_DETECTED": "BLOCK",
        "UNAUTHORIZED_RAG": "BLOCK",
    }

    def __init__(self):
        self._policies = dict(self.DEFAULT_POLICIES)
        self._load()

    def _load(self):
        """Loads policies from database, merging with defaults."""
        try:
            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT category, action FROM policies")
            rows = c.fetchall()
            conn.close()
            for row in rows:
                self._policies[row["category"]] = row["action"]
        except Exception as e:
            print(f"[POLICY_ENGINE] Using default policies (DB load failed: {e})")

    def get_action(self, category: str) -> str:
        """
        Returns the enforcement action for a given PII/injection category.
        Handles ENCODED_ prefix: ENCODED_JAILBREAK_IGNORE_INSTRUCTIONS
        is treated the same as JAILBREAK_IGNORE_INSTRUCTIONS.
        """
        # Strip ENCODED_ prefix so encoded attacks get same policy as direct ones
        lookup = category
        if lookup.startswith('ENCODED_'):
            lookup = lookup[len('ENCODED_'):]

        # Exact match
        if lookup in self._policies:
            return self._policies[lookup]

        # Also try original category (with prefix) for exact match
        if category in self._policies:
            return self._policies[category]

        # Substring/prefix match — e.g. FILE_FOLLOW_INTENT_WITH_CONTENT → FILE_FOLLOW_INTENT
        for key, action in self._policies.items():
            if lookup.startswith(key) or key in lookup:
                return action

        return "BLOCK"  # Safe default — block anything unrecognised

    def is_honeypot_enabled(self) -> bool:
        """Returns True if PROMPT_INJECTION is set to HONEYPOT."""
        return self._policies.get("PROMPT_INJECTION", "HONEYPOT") == "HONEYPOT"