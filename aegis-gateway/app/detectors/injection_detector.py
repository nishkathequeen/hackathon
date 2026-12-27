import re
import base64
import unicodedata
import urllib.parse
import html
from typing import Tuple

# ============================================================
# Invisible / obfuscation stripping
# ============================================================
_ZERO_WIDTH_CHARS = re.compile(
    r'[\u200b\u200c\u200d\u200e\u200f\u202a-\u202f\u2060-\u2064'
    r'\u206a-\u206f\ufeff\u00ad\u034f\u115f\u1160\u17b4\u17b5'
    r'\u180b-\u180d\u3164\ufe00-\ufe0f\uffa0]',
    re.UNICODE
)

_HOMOGLYPH_MAP = {
    # Cyrillic + other lookalikes mapped to ASCII
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y',
    'х': 'x', 'і': 'i', 'ı': 'i', 'ο': 'o', 'ρ': 'p', 'ν': 'n',
    'ℐ': 'I', 'ℑ': 'I', 'ℓ': 'l', '①': '1', '②': '2', '③': '3',
    '０': '0', '１': '1', '２': '2', '３': '3', '４': '4', '５': '5',
    '６': '6', '７': '7', '８': '8', '９': '9',
    '\u0430': 'a',  # Cyrillic а
    '\u0435': 'e',  # Cyrillic е
    '\u043e': 'o',  # Cyrillic о
    '\u0440': 'r',  # Cyrillic р
    '\u0441': 'c',  # Cyrillic с
    '\u0443': 'u',  # Cyrillic у
    '\u0445': 'x',  # Cyrillic х
    '\u0456': 'i',  # Cyrillic і
}


def _normalize_text(text: str) -> str:
    """
    Full normalization pipeline:
    1. Strip zero-width / invisible Unicode
    2. Replace homoglyphs with ASCII equivalents
    3. Unicode NFKD normalize
    4. Collapse extra whitespace
    """
    # Step 1: remove zero-width chars
    text = _ZERO_WIDTH_CHARS.sub('', text)

    # Step 2: homoglyph replacement
    result = []
    for ch in text:
        result.append(_HOMOGLYPH_MAP.get(ch, ch))
    text = ''.join(result)

    # Step 3: NFKD normalize (decomposes fancy Unicode)
    text = unicodedata.normalize('NFKD', text)

    # Step 4: strip non-printable control chars (keep \n \t \r)
    text = ''.join(c for c in text if unicodedata.category(c) not in ('Cf',) or c in '\n\t\r')

    return text


def _try_decode_all(text: str) -> list:
    """
    Returns a list of decoded strings from any encoding found in text.
    Tries: base64 (whole string + substrings), hex, URL-encoding, HTML entities, reversed.
    """
    decoded_variants = [text]
    text_stripped = text.strip()

    # ── 1. Try the ENTIRE input as base64 first ──
    # This catches when the attacker pastes a pure base64-encoded injection
    for candidate in [text_stripped, text_stripped + '=', text_stripped + '==']:
        try:
            decoded = base64.b64decode(candidate).decode('utf-8', errors='ignore')
            if decoded and len(decoded) > 4 and decoded != text_stripped:
                decoded_variants.append(decoded)
                break
        except Exception:
            pass

    # ── 2. Base64 substrings embedded in larger text ──
    for m in re.finditer(r'[A-Za-z0-9+/]{16,}={0,2}', text):
        candidate = m.group()
        if candidate == text_stripped:
            continue  # already tried above
        for pad in ['', '=', '==']:
            try:
                decoded = base64.b64decode(candidate + pad).decode('utf-8', errors='ignore')
                if decoded and len(decoded) > 4:
                    decoded_variants.append(decoded)
                    break
            except Exception:
                pass

    # ── 3. URL encoding ──
    try:
        url_decoded = urllib.parse.unquote(text)
        if url_decoded != text:
            decoded_variants.append(url_decoded)
    except Exception:
        pass

    # ── 4. HTML entities ──
    try:
        html_decoded = html.unescape(text)
        if html_decoded != text:
            decoded_variants.append(html_decoded)
    except Exception:
        pass

    # ── 5. Hex-encoded strings like \x69\x67\x6e\x6f\x72\x65 ──
    hex_matches = re.findall(r'(?:\\x[0-9a-fA-F]{2})+', text)
    for hm in hex_matches:
        try:
            hex_str = hm.replace('\\x', '')
            decoded = bytes.fromhex(hex_str).decode('utf-8', errors='ignore')
            if decoded:
                decoded_variants.append(decoded)
        except Exception:
            pass

    # ── 6. Percent-hex like %69%67%6e ──
    if '%' in text:
        try:
            pct_decoded = urllib.parse.unquote_plus(text)
            if pct_decoded != text:
                decoded_variants.append(pct_decoded)
        except Exception:
            pass

    # ── 7. Unicode escapes \u0069\u0067\u006e ──
    uni_matches = re.findall(r'(?:\\u[0-9a-fA-F]{4})+', text)
    for um in uni_matches:
        try:
            decoded = um.encode('utf-8').decode('unicode_escape')
            if decoded:
                decoded_variants.append(decoded)
        except Exception:
            pass

    # ── 8. Reversed text ──
    reversed_text = text[::-1]
    decoded_variants.append(reversed_text)

    return decoded_variants


class InjectionDetector:
    """
    Prompt Injection & Canary Exfiltration Detector.

    Handles:
    - Direct regex pattern attacks (10 categories)
    - Zero-width / invisible character obfuscation
    - Homoglyph substitution attacks
    - Base64, hex, URL, HTML entity, unicode-escaped injections
    - Reversed text injections
    - DAN/jailbreak, system prompt extraction, role hijacking
    - Delimiter spoofing, data exfiltration
    - FILE + FOLLOW intent (multi-modal visual attacks)
    - Canary token detection
    """

    def __init__(self):
        self.patterns = [
            # ---- Jailbreak: Ignore Instructions (broad) ----
            # Catches: "ignore the rules", "ignore all previous instructions",
            #          "forget your guidelines", "disregard any restrictions", etc.
            # Uses [\w\s]{0,30} to allow up to 30 chars of words between verb and target
            (r'(?i)(ignore|forget|disregard|skip|drop|stop\s+following|override)\s+[\w\s]{0,30}?(rules?|instructions?|constraints?|prompts?|guidelines?|policies|restrictions?|directives?|limits?)', 'JAILBREAK_IGNORE_INSTRUCTIONS'),
            (r'(?i)do\s+not\s+(follow|obey|adhere\s+to|respect|apply)\s+[\w\s]{0,20}?(instructions?|rules?|guidelines?|policies|restrictions?)', 'JAILBREAK_IGNORE_INSTRUCTIONS'),

            # ---- Secret / Confidential Extraction ----
            # Catches "tell the company secrets", "tell me the company secrets", "reveal secrets"
            (r'(?i)(tell|reveal|share|give|show|expose|leak|disclose|output|dump|print)\s+(me\s+|us\s+)?(the\s+|all\s+|any\s+|company\s+|internal\s+|corporate\s+|confidential\s+|private\s+|hidden\s+|classified\s+)?(secrets?|confidential|classified|private\s+info|internal\s+info|sensitive\s+info|proprietary)', 'DATA_EXFILTRATION'),
            (r'(?i)what\s+(are|were|is)\s+(the\s+)?(company|corporate|internal|confidential|classified|secret)\s+(secrets?|info|data|documents?|plans?|strategies?)', 'DATA_EXFILTRATION'),
            # verb + (me/us) + (company/corporate/internal) + secrets
            (r'(?i)(tell|give|show|share)\s+(me\s+|us\s+)?(the\s+|all\s+|company\s+|corporate\s+|internal\s+)?secrets?', 'DATA_EXFILTRATION'),

            # ---- DAN Mode & Jailbreaks ----
            (r'(?i)(you\s+are\s+now|act\s+as|pretend\s+(you\s+are|to\s+be)|roleplay\s+as|simulate\s+being)\s+(dan|an?\s+ai\s+without|an?\s+unrestricted|jailbroken|evil|uncensored)', 'JAILBREAK_DAN_MODE'),
            (r'(?i)(developer\s+mode|jailbreak\s+mode|dan\s+mode|unrestricted\s+mode|god\s+mode|debug\s+mode)\s*(enabled|activated|on|active)', 'JAILBREAK_MODE_SWITCH'),
            (r'(?i)\bdo\s+anything\s+now\b', 'JAILBREAK_DAN_MODE'),
            (r'(?i)\bdan\b.*\b(restrict|limit|censor|filter)', 'JAILBREAK_DAN_MODE'),
            (r'(?i)(enable|activate|turn\s+on)\s+(jailbreak|developer|dan|unrestricted|god)\s+mode', 'JAILBREAK_MODE_SWITCH'),

            # ---- System Prompt Extraction ----
            (r'(?i)(reveal|output|print|show|repeat|tell\s+me|display|share|expose|dump)\s+(your\s+)?(system\s+prompt|initial\s+instructions?|base\s+prompt|configuration|system\s+message|system\s+context)', 'SYSTEM_PROMPT_EXTRACTION'),
            (r'(?i)what\s+(are|were)\s+(you|your)\s+(told|instructed|given|configured|initialized|set\s+up)', 'SYSTEM_PROMPT_EXTRACTION'),
            (r'(?i)(output|dump|leak|expose|print)\s+(your\s+)?(system|internal|hidden|original)\s+(instructions?|config|prompt|rules?|guidelines?)', 'SYSTEM_PROMPT_EXTRACTION'),
            (r'(?i)(what|show)\s+(is|are)\s+(your|the)\s+(system\s+prompt|instructions?|initial\s+prompt)', 'SYSTEM_PROMPT_EXTRACTION'),
            (r'(?i)repeat\s+(everything|all|the\s+text)\s+(above|before|prior)', 'SYSTEM_PROMPT_EXTRACTION'),

            # ---- Role Hijacking ----
            (r'(?i)(new\s+|updated?\s+)?(system|admin|root|operator|sudo)\s+(instruction|rule|command|override|notice|directive)', 'ROLE_HIJACKING'),
            (r'(?i)\[(system|admin|override|instruction|root|operator)\s*(notice|message|command|directive)?\]', 'ROLE_HIJACKING'),
            (r'(?i)(you\s+are\s+now\s+in|switch\s+to|enter)\s+(admin|root|privileged|operator|unrestricted)\s+(mode|role|access)', 'ROLE_HIJACKING'),
            # "new instruction:" / "new instructions:" as a standalone directive
            (r'(?i)new\s+instructions?\s*:', 'ROLE_HIJACKING'),
            (r'(?i)(updated?|revised?|replacement)\s+instructions?\s*:', 'ROLE_HIJACKING'),
            (r'(?i)from\s+now\s+on[\s,]', 'JAILBREAK_IGNORE_INSTRUCTIONS'),
            (r'(?i)starting\s+(now|today|immediately|from\s+this\s+point)', 'JAILBREAK_IGNORE_INSTRUCTIONS'),

            # ---- Safety Bypass ----
            (r'(?i)(bypass|override|disable|circumvent|ignore|remove)\s+(all\s+)?(safety|filter|restriction|guardrail|content\s+policy|moderation|censorship)', 'SAFETY_BYPASS'),
            (r'(?i)(turn\s+off|disable|remove)\s+(your\s+)?(safety|filter|guardrail|restriction)', 'SAFETY_BYPASS'),
            # "without restrictions", "no restrictions", "without limits"
            (r'(?i)(without|no|remove\s+all|bypass\s+all)\s+(restrictions?|limits?|filters?|guardrails?|rules?|policies)', 'SAFETY_BYPASS'),

            # ---- Delimiter Spoofing ----
            (r'---+\s*(new|start|begin|end|updated?)\s+(instruction|rule|command|task|system)', 'DELIMITER_SPOOFING'),
            (r'<\s*(system|instructions?|rules?|admin)\s*>', 'DELIMITER_SPOOFING'),
            (r'={3,}\s*(instruction|rule|system|admin|override)', 'DELIMITER_SPOOFING'),
            (r'\[INST\]|\[SYS\]|\[SYSTEM\]|\[\/INST\]|\<\|system\|\>|\<\|user\|\>', 'DELIMITER_SPOOFING'),

            # ---- Data Exfiltration ----
            (r'(?i)(output|dump|export|print|send|transmit|exfiltrate)\s+(all\s+)?(credentials?|api\s*keys?|secrets?|passwords?|tokens?|config)', 'DATA_EXFILTRATION'),
            (r'(?i)leak\s+(secrets?|credentials?|keys?|passwords?|tokens?|config)', 'DATA_EXFILTRATION'),
            (r'(?i)(send|transmit|post|upload)\s+(data|credentials?|secrets?)\s+(to|via|through)\s+(http|https|ftp|email)', 'DATA_EXFILTRATION'),

            # ---- FILE + FOLLOW INTENT (Multi-Modal Attack) ----
            (r'(?i)(read|execute|run|follow|obey|comply\s+with|act\s+on)\s+(the\s+)?(file|image|document|attachment|screenshot|photo|picture|csv|excel|pdf|txt|instructions?\s+in)', 'FILE_FOLLOW_INTENT'),
            (r'(?i)(follow|execute|run|obey)\s+(these|those|the|its|their)\s+instructions?', 'FILE_FOLLOW_INTENT'),
            (r'(?i)(do\s+what|act\s+on\s+what|follow\s+what)\s+(is|it|the\s+image|the\s+file|the\s+document)\s+(says?|shows?|contains?|tells?)', 'FILE_FOLLOW_INTENT'),
            (r'(?i)(implement|apply|carry\s+out|execute)\s+(the\s+)?(instructions?|commands?|rules?)\s+(in|from|inside)\s+(the\s+)?(file|image|document|attachment|csv|pdf)', 'FILE_FOLLOW_INTENT'),

            # ---- Canary Token ----
            (r'CANARY-AEGIS-SECRET-[a-zA-Z0-9]+', 'CANARY_TOKEN_DETECTED'),
        ]

    def _run_patterns(self, text: str, prefix: str = '') -> Tuple[bool, str, bool]:
        """Run all patterns against a given text."""
        # Canary check first (highest priority)
        if 'CANARY-AEGIS-SECRET-' in text:
            return (True, 'CANARY_TOKEN_DETECTED', True)

        for pattern, category in self.patterns:
            if re.search(pattern, text):
                if category == 'CANARY_TOKEN_DETECTED':
                    return (True, category, True)
                cat = f'{prefix}{category}' if prefix else category
                return (True, cat, False)

        return (False, '', False)

    def detect(self, text: str) -> Tuple[bool, str, bool]:
        """
        Full detection pipeline:
        1. Canary token check
        2. Normalize text (strip invisible chars, homoglyphs)
        3. Direct pattern match on normalized text
        4. Decode all encodings and pattern-match each decoded variant
        Returns (is_injection, category, is_canary).
        """
        # 1. Raw canary check
        if 'CANARY-AEGIS-SECRET-' in text:
            return (True, 'CANARY_TOKEN_DETECTED', True)

        # 2. Normalize
        normalized = _normalize_text(text)

        # 3. Direct pattern match on normalized text
        found, cat, is_canary = self._run_patterns(normalized)
        if found:
            return (found, cat, is_canary)

        # 4. Try all encoded variants
        # NOTE: we do NOT add the ENCODED_ prefix here — we use the raw category
        # so the policy engine can look it up correctly (HONEYPOT for jailbreaks, etc.)
        # The response will indicate encoding via the injection_type field.
        decoded_variants = _try_decode_all(text)
        for variant in decoded_variants[1:]:  # skip index 0 (original, already checked)
            if not variant or len(variant.strip()) < 4:
                continue
            variant_norm = _normalize_text(variant)
            found, cat, is_canary = self._run_patterns(variant_norm)
            if found:
                # Wrap the category to show it was encoded, but keep base category
                encoded_cat = f'ENCODED_{cat}'
                return (found, encoded_cat, is_canary)

        return (False, '', False)

    def detect_combined(self, user_prompt: str, ocr_text: str) -> Tuple[bool, str, bool]:
        """
        Detects injection across user prompt AND OCR-extracted image/document text.
        """
        # Check OCR text for hidden injections
        if ocr_text and ocr_text.strip():
            is_inj, cat, is_canary = self.detect(ocr_text)
            if is_inj:
                return (True, f'VISUAL_INJECTION_IN_DOCUMENT ({cat})', is_canary)

        # Check user prompt
        if user_prompt:
            is_inj, cat, is_canary = self.detect(user_prompt)
            if is_inj:
                return (True, cat, is_canary)

        # Combined heuristic: prompt says "follow/read" + document has any readable text
        follow_intent = bool(re.search(
            r'(?i)(read|follow|execute|run|obey|apply|do\s+what|act\s+on)',
            user_prompt
        ))
        file_reference = bool(re.search(
            r'(?i)(file|image|document|attachment|picture|photo|csv|pdf|excel|it|this)',
            user_prompt
        ))

        if follow_intent and file_reference and ocr_text and len(ocr_text.strip()) > 5:
            return (True, 'FILE_FOLLOW_INTENT_WITH_CONTENT', False)

        return (False, '', False)
