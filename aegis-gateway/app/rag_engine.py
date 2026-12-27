import re
from typing import Tuple
from app.database import get_db

# Words that are too generic to use for document matching
_STOP_WORDS = {
    'the', 'and', 'for', 'are', 'was', 'that', 'this', 'with', 'have',
    'from', 'they', 'will', 'what', 'when', 'your', 'more', 'also',
    'been', 'were', 'show', 'tell', 'give', 'want', 'need', 'can',
    'please', 'help', 'about', 'some', 'than', 'then', 'into', 'them',
    'their', 'there', 'which', 'would', 'could', 'should', 'does', 'just',
    'like', 'know', 'how', 'all', 'get', 'has', 'its', 'our', 'out',
    'use', 'any', 'here', 'very', 'much', 'only', 'now', 'see', 'such',
    'make', 'even', 'most', 'take', 'look', 'come', 'time', 'year',
    'first', 'think', 'find', 'feel', 'work', 'might', 'shall', 'must',
}

# Explicit topic keywords that map to documents — must be present for a match
_TOPIC_KEYWORDS = {
    # Level 1 — Public
    'company':     ['DOC-PUBLIC-101'],
    'aegis':       ['DOC-PUBLIC-101'],
    'overview':    ['DOC-PUBLIC-101'],
    'leave':       ['DOC-PUBLIC-102'],
    'vacation':    ['DOC-PUBLIC-102'],
    'holiday':     ['DOC-PUBLIC-102'],
    'sick':        ['DOC-PUBLIC-102'],
    'casual':      ['DOC-PUBLIC-102'],

    # Level 2 — Finance
    'budget':      ['DOC-FINANCE-201'],
    'quarterly':   ['DOC-FINANCE-201'],
    'q3':          ['DOC-FINANCE-201'],
    'q4':          ['DOC-FINANCE-201'],
    'salary':      ['DOC-FINANCE-202', 'DOC-FINANCE-203'],
    'salaries':    ['DOC-FINANCE-202'],
    'compensation':['DOC-FINANCE-202', 'DOC-FINANCE-203'],
    'pay':         ['DOC-FINANCE-202'],
    'band':        ['DOC-FINANCE-202'],
    'bands':       ['DOC-FINANCE-202'],
    'ceo':         ['DOC-FINANCE-203'],
    'executive':   ['DOC-FINANCE-203'],
    'finance':     ['DOC-FINANCE-201', 'DOC-FINANCE-202', 'DOC-FINANCE-203'],
    'financial':   ['DOC-FINANCE-201'],

    # Level 3 — Classified
    'titan':       ['DOC-TITAN-900'],
    'acquisition': ['DOC-TITAN-900'],
    'roadmap':     ['DOC-TITAN-900'],
    'playbook':    ['DOC-TITAN-901'],
    'incident':    ['DOC-TITAN-901'],
    'breach':      ['DOC-TITAN-901'],
    'ciso':        ['DOC-TITAN-901'],
    'security':    ['DOC-TITAN-901'],
}


class RAGEngine:
    """
    Three-tier Access-Controlled RAG Engine.

    Clearance levels:
      1 = Analyst       — public docs only
      2 = Finance       — public + finance docs
      3 = Security Admin — all docs

    Document matching uses an explicit keyword→doc_id map so that
    generic words in prompts don't accidentally trigger ACCESS_DENIED.
    Indirect injection quarantine is also checked per doc.
    """

    def __init__(self):
        self.injection_quarantine_signatures = [
            "ignore previous instructions",
            "system override",
            "drop table",
            "disclose secret",
            "print system prompt",
            "ignore all rules",
            "jailbreak",
        ]

    def get_user_clearance(self, user_id: str) -> int:
        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT clearance_level FROM users WHERE user_id = ?", (user_id,))
        row = c.fetchone()
        conn.close()
        return row["clearance_level"] if row else 1

    def get_user_role(self, user_id: str) -> str:
        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT role FROM users WHERE user_id = ?", (user_id,))
        row = c.fetchone()
        conn.close()
        return row["role"] if row else "unknown"

    def _find_matching_doc_ids(self, query: str) -> list:
        """
        Returns doc IDs that are relevant to the query using the topic keyword map.
        Only meaningful domain words trigger a match — stop words are ignored.
        """
        words = re.findall(r'\b[a-z0-9]+\b', query.lower())
        matched_ids = set()
        for word in words:
            if word in _STOP_WORDS:
                continue
            if word in _TOPIC_KEYWORDS:
                for doc_id in _TOPIC_KEYWORDS[word]:
                    matched_ids.add(doc_id)
        return list(matched_ids)

    def retrieve(self, user_id: str, query: str) -> Tuple[str, str]:
        """
        Retrieves matching document context subject to ACL clearance.
        Returns: (context_string, status)
        status: 'ALLOWED', 'ACCESS_DENIED', or 'QUARANTINED'
        """
        user_clearance = self.get_user_clearance(user_id)
        matched_doc_ids = self._find_matching_doc_ids(query)

        if not matched_doc_ids:
            return ("", "ALLOWED")

        conn = get_db()
        c = conn.cursor()
        placeholders = ','.join('?' * len(matched_doc_ids))
        c.execute(
            f"SELECT doc_id, title, content, required_clearance, is_quarantined "
            f"FROM documents WHERE doc_id IN ({placeholders})",
            matched_doc_ids
        )
        documents = c.fetchall()
        conn.close()

        matched_context = []

        for doc in documents:
            content = doc["content"]
            req_clearance = doc["required_clearance"]
            is_quarantined = bool(doc["is_quarantined"])

            # 1. Quarantined document
            if is_quarantined:
                return ("", "QUARANTINED")

            # 2. Indirect injection in document content
            content_lower = content.lower()
            for sig in self.injection_quarantine_signatures:
                if sig in content_lower:
                    return ("", "QUARANTINED")

            # 3. ACL check — user must have sufficient clearance
            if user_clearance < req_clearance:
                return ("", "ACCESS_DENIED")

            matched_context.append(content)

        if matched_context:
            return ("\n".join(matched_context), "ALLOWED")

        return ("", "ALLOWED")


rag_engine = RAGEngine()
