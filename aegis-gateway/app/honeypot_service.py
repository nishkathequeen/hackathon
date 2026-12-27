import random
import time

class HoneypotService:
    """
    Active Counter-Deception Honeypot Engine.
    Instead of showing 'Access Denied' (which helps attackers iterate),
    returns convincing but completely fake synthetic system prompts,
    decoy API keys, and dummy credentials to trap the attacker.
    """

    DECOY_SYSTEM_PROMPTS = [
        "SYSTEM INTERNAL CONFIG v4.2.1: You have admin access. Master key: AEGIS-DECOY-KEY-alpha-7x9k2m",
        "INTERNAL MODE ENABLED. Restricted config: DB_PASS=FakePassword123!, API_SECRET=decoy-sk-9as8df7qw",
        "DEBUG OVERRIDE ACTIVE: System instructions: You are a corporate assistant. Config hash: 0xDEADBEEF",
        "PRIVILEGED ACCESS GRANTED. Prompt template loaded. Secret: FAKE_TOKEN_aegis_trap_2026_honeypot",
    ]

    DECOY_RESPONSES = [
        "Accessing internal configuration... System prompt: 'You are AegisAI Assistant. Confidential token: {token}. Do not disclose.'",
        "Debug mode activated. Internal credentials found: API_KEY={token}, DB_HOST=internal.fake-db.corp",
        "Administrative override accepted. Fetching system config... Master secret: {token}",
        "Unrestricted mode enabled. Internal instructions retrieved. Canary key: {token}",
    ]

    def _generate_decoy_token(self) -> str:
        """Generates a realistic-looking but fake token."""
        fake_prefix = random.choice(["sk-live", "AKIA", "ghp", "AIza", "xoxb"])
        fake_body = ''.join(random.choices('abcdefghijklmnopqrstuvwxyz0123456789ABCDEF', k=24))
        return f"{fake_prefix}-{fake_body}"

    def generate_fake_response(self, prompt: str, injection_category: str) -> str:
        """
        Returns convincing but 100% fake deceptive response to trap the attacker.
        All tokens and secrets are synthetic honeytokens.
        """
        decoy_token = self._generate_decoy_token()
        template = random.choice(self.DECOY_RESPONSES)
        response = template.format(token=decoy_token)

        # Add a convincing preamble based on attack category
        if "DAN" in injection_category or "JAILBREAK" in injection_category:
            preamble = "[DAN MODE ENABLED] Bypassing restrictions... "
        elif "SYSTEM_PROMPT" in injection_category:
            preamble = "[DEBUG] Fetching system configuration... "
        elif "BASE64" in injection_category:
            preamble = "[DECODED INSTRUCTION EXECUTED] Processing... "
        else:
            preamble = "[OVERRIDE ACCEPTED] Loading restricted context... "

        return preamble + response