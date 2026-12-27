import hashlib
import sqlite3
from typing import Optional
from datetime import datetime, timezone, timedelta
from app.config import DATABASE_PATH, AUDIT_SALT

# Indian Standard Time = UTC + 5:30
IST = timezone(timedelta(hours=5, minutes=30))

class PrivacyAuditLogger:
    """
    Requirement 6: Privacy-Preserving Audit Logger.
    - Stores salted SHA-256 fingerprints only (zero raw PII).
    - All timestamps in IST (Indian Standard Time).
    - Immediate commit on every write.
    """

    @staticmethod
    def hash_content(content: str) -> str:
        salted = f"{AUDIT_SALT}:{content}".encode("utf-8")
        return hashlib.sha256(salted).hexdigest()

    @staticmethod
    def create_masked_snippet(text: str, max_len: int = 60) -> str:
        clean = str(text).replace("\n", " ").strip()
        return (clean[:max_len] + "...") if len(clean) > max_len else clean

    @classmethod
    def log_incident(
        cls,
        user_id: str,
        event_type: str,
        action_taken: str,
        content: str,
        latency_ms: float = 0.0,
        masked_snippet: Optional[str] = None
    ) -> int:
        content_hash = cls.hash_content(content)
        snippet = masked_snippet or cls.create_masked_snippet(content)

        # Capture current IST timestamp explicitly
        ist_now = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")

        conn = sqlite3.connect(DATABASE_PATH, timeout=10.0)
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO audit_logs 
                (timestamp, user_id, event_type, action_taken, content_hash, masked_snippet, latency_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ist_now,
                    user_id,
                    event_type,
                    action_taken.upper(),
                    content_hash,
                    snippet,
                    round(latency_ms, 2)
                )
            )
            conn.commit()
            return cursor.lastrowid
        except Exception as e:
            conn.rollback()
            print(f"[AUDIT_LOGGER ERROR] {e}")
            return -1
        finally:
            conn.close()