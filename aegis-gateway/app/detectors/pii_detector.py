"""
PIIDetector — Robust against:
  - Standard separators: space, dash, dot, comma, underscore, slash, colon, &, #, @, etc.
  - Special characters between digit groups
  - Zero-width / invisible Unicode injected between digits
  - Validates Aadhaar via UIDAI Verhoeff D5 checksum (with format-only fallback)
  - Validates credit/debit cards via Luhn Mod-10
  - Detects PAN, Indian phone, API keys, connection strings
"""

import re
import unicodedata
from typing import List, Dict, Any

# ============================================================
# Verhoeff D5 Dihedral Tables (UIDAI Aadhaar checksum)
# ============================================================
_D = [
    [0,1,2,3,4,5,6,7,8,9],
    [1,2,3,4,0,6,7,8,9,5],
    [2,3,4,0,1,7,8,9,5,6],
    [3,4,0,1,2,8,9,5,6,7],
    [4,0,1,2,3,9,5,6,7,8],
    [5,9,8,7,6,0,4,3,2,1],
    [6,5,9,8,7,1,0,4,3,2],
    [7,6,5,9,8,2,1,0,4,3],
    [8,7,6,5,9,3,2,1,0,4],
    [9,8,7,6,5,4,3,2,1,0],
]
_P = [
    [0,1,2,3,4,5,6,7,8,9],
    [1,5,7,6,2,8,3,0,9,4],
    [5,8,0,3,7,9,6,1,4,2],
    [8,9,1,6,0,4,3,5,2,7],
    [9,4,5,3,1,2,6,8,7,0],
    [4,2,8,6,5,7,3,9,0,1],
    [2,7,9,3,8,0,6,4,1,5],
    [7,0,4,6,9,1,3,2,5,8],
]
_INV = [0,4,3,2,1,5,6,7,8,9]


def _verhoeff_validate(digits: str) -> bool:
    """UIDAI Verhoeff D5 checksum validation."""
    try:
        d = [int(c) for c in reversed(digits)]
        c = 0
        for i, v in enumerate(d):
            c = _D[c][_P[i % 8][v]]
        return c == 0
    except Exception:
        return False


def _luhn_validate(digits: str) -> bool:
    """Luhn Mod-10 validation for credit/debit cards."""
    try:
        d = [int(c) for c in digits]
        total = 0
        for i, v in enumerate(reversed(d)):
            if i % 2 == 1:
                v *= 2
                if v > 9:
                    v -= 9
            total += v
        return total % 10 == 0
    except Exception:
        return False


def _strip_invisible(text: str) -> str:
    """Remove zero-width and invisible Unicode characters."""
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in ('Cf', 'Cc') and ch not in ('\t', '\n', '\r'):
            continue
        out.append(ch)
    return ''.join(out)


def _only_digits(text: str) -> str:
    """Return only the digit characters from text."""
    return re.sub(r'[^0-9]', '', text)


# ── Separator: any non-digit, non-letter characters (0–4 chars)
# Covers: space, dash, dot, comma, underscore, slash, colon, &, @, #, etc.
_SEP_PAT = r'[^0-9A-Za-z]{0,4}'

# ── Aadhaar: three groups of 4 digits separated by optional non-alphanum chars
# Anchored so it doesn't match inside a longer digit string
_AADHAAR_RE = re.compile(
    r'(?<![0-9])(\d{4}' + _SEP_PAT + r'\d{4}' + _SEP_PAT + r'\d{4})(?![0-9])'
)

# ── PAN: 5 uppercase letters, 4 digits, 1 uppercase letter
_PAN_RE = re.compile(r'(?<![A-Z0-9])([A-Z]{5}[0-9]{4}[A-Z])(?![A-Z0-9])')

# ── Indian mobile: optional +91/0, then [6-9] followed by 9 digits
_PHONE_RE = re.compile(
    r'(?<!\d)(\+91[\s\-]?|0)?([6-9]\d{9})(?!\d)'
)

# ── Credit/Debit card: 4-4-4-4 digit groups (13–19 digits total)
_CARD_RE = re.compile(
    r'(?<![0-9])(\d{4}' + _SEP_PAT + r'\d{4}' + _SEP_PAT + r'\d{4}' + _SEP_PAT + r'\d{1,4})(?![0-9])'
)

# ── API key patterns
_API_PATTERNS = [
    (re.compile(r'sk-[a-zA-Z0-9]{20,}'),                                              'OPENAI_API_KEY'),
    (re.compile(r'AKIA[A-Z0-9]{16}'),                                                 'AWS_ACCESS_KEY'),
    (re.compile(r'ghp_[a-zA-Z0-9]{36}'),                                              'GITHUB_TOKEN'),
    (re.compile(r'AIza[a-zA-Z0-9\-_]{35}'),                                           'GOOGLE_API_KEY'),
    (re.compile(r'xox[baprs]-[a-zA-Z0-9\-]{10,}'),                                   'SLACK_TOKEN'),
    (re.compile(r'(?i)(password|passwd|secret|token|api[_\s]?key)\s*[:=]\s*\S{8,}'), 'GENERIC_SECRET'),
    (re.compile(r'postgres://[^\s]+'),                                                 'DB_CONNECTION_STRING'),
    (re.compile(r'mysql://[^\s]+'),                                                    'DB_CONNECTION_STRING'),
    (re.compile(r'mongodb://[^\s]+'),                                                  'DB_CONNECTION_STRING'),
    (re.compile(r'redis://[^\s]+'),                                                    'DB_CONNECTION_STRING'),
]


class PIIDetector:

    def scan(self, text: str) -> List[Dict[str, Any]]:
        """
        Scan text for PII. Returns list of detected items.

        Aadhaar detection strategy (defence-in-depth):
          1. Match the 4-4-4 format pattern
          2. Validate with Verhoeff checksum (real UIDAI validation)
          3. If checksum fails BUT the format is unambiguously Aadhaar-like
             (labelled with keyword 'aadhaar', 'uid', 'aadhar') → still mask it.
             This prevents real Aadhaar numbers from slipping through due to
             user typos in the checksum digit or OCR errors.
        """
        clean = _strip_invisible(text)
        clean_lower = clean.lower()
        results = []

        # ── 1. Aadhaar ──
        for m in _AADHAAR_RE.finditer(clean):
            raw = m.group(1)
            digits = _only_digits(raw)
            if len(digits) != 12:
                continue

            verhoeff_ok = _verhoeff_validate(digits)

            # Check if the surrounding context labels this as Aadhaar
            # (50-char window before the match)
            context_before = clean_lower[max(0, m.start()-50): m.start()]
            is_labelled = any(kw in context_before for kw in (
                'aadhaar', 'aadhar', 'aadhaaar', 'uid', 'uidai',
                'adhar', 'adhaar', 'आधार'
            ))

            if verhoeff_ok or is_labelled:
                results.append({
                    "type": "AADHAAR",
                    "value": raw,
                    "start": m.start(),
                    "end": m.end(),
                    "validated": verhoeff_ok
                })

        # ── 2. PAN card ──
        for m in _PAN_RE.finditer(clean.upper()):
            original_val = clean[m.start(1):m.end(1)]
            results.append({
                "type": "PAN",
                "value": original_val,
                "start": m.start(1),
                "end": m.end(1),
                "validated": True
            })

        # ── 3. Indian phone numbers ──
        for m in _PHONE_RE.finditer(clean):
            raw = m.group(0)
            digits = _only_digits(raw)
            if len(digits) >= 10:
                results.append({
                    "type": "PHONE",
                    "value": raw,
                    "start": m.start(),
                    "end": m.end(),
                    "validated": True
                })

        # ── 4. Credit / Debit cards (Luhn validated) ──
        for m in _CARD_RE.finditer(clean):
            raw = m.group(1)
            digits = _only_digits(raw)
            if 13 <= len(digits) <= 19 and _luhn_validate(digits):
                already = any(
                    r['type'] == 'AADHAAR' and
                    _only_digits(r['value']) == digits[:12]
                    for r in results
                )
                if not already:
                    results.append({
                        "type": "CREDIT_CARD",
                        "value": raw,
                        "start": m.start(),
                        "end": m.end(),
                        "validated": True
                    })

        # ── 5. API Keys / Secrets ──
        for pat, key_type in _API_PATTERNS:
            for m in pat.finditer(clean):
                val = m.group()
                if len(val) < 8:
                    continue
                results.append({
                    "type": "API_KEY",
                    "subtype": key_type,
                    "value": val[:30] + ("..." if len(val) > 30 else ""),
                    "start": m.start(),
                    "end": m.end(),
                    "validated": True
                })
                break  # one per key type

        return results

    def mask(self, text: str, pii_results: List[Dict[str, Any]]) -> str:
        """Replace detected PII with privacy-preserving tokens."""
        masked = text
        for item in sorted(pii_results, key=lambda x: x['start'], reverse=True):
            pii_type = item['type']
            original = item['value']

            if pii_type == 'AADHAAR':
                digits = _only_digits(original)
                replacement = f"[AADHAAR-XXXX-XXXX-{digits[-4:]}]"
            elif pii_type == 'PAN':
                replacement = f"[PAN-{original[:3].upper()}XXXXXXX]"
            elif pii_type == 'PHONE':
                digits = _only_digits(original)
                replacement = f"[PHONE-XXXXXX{digits[-4:]}]"
            elif pii_type == 'CREDIT_CARD':
                digits = _only_digits(original)
                replacement = f"[CARD-XXXX-XXXX-XXXX-{digits[-4:]}]"
            elif pii_type == 'API_KEY':
                replacement = f"[{item.get('subtype', 'API_KEY')}-REDACTED]"
            else:
                replacement = f"[{pii_type}-REDACTED]"

            masked = masked.replace(original, replacement, 1)

        return masked
