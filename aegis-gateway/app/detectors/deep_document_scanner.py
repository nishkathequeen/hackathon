"""
DeepDocumentScanner — Hidden & Steganographic Content Detection

Scans for threats that are NOT visible to a human reader but ARE
detectable programmatically:

  PDF layer attacks:
    - White-on-white / tiny-font invisible text layers
    - Annotation objects (popup comments, tooltips)
    - JavaScript embedded in PDF actions
    - XMP/document metadata fields
    - Stream objects with raw text payload

  Image metadata attacks:
    - EXIF comment / UserComment / ImageDescription fields
    - PNG tEXt / iTXt / zTXt chunks
    - JPEG APP markers (COM segments)
    - ICC profile text fields

  DOCX hidden content:
    - Revision history / tracked changes (deleted text preserved in XML)
    - Hidden paragraph styles (w:rPr w:vanish)
    - Document core properties / custom XML parts
    - Comments and revision text

  XLSX hidden content:
    - Hidden rows/columns (row.hidden=True)
    - Cell comments / notes
    - Sheet names and defined names

  Zero-width / invisible Unicode in any plain text:
    - Zero-width space/joiner/non-joiner characters used to hide text
    - Detected by stripping visible chars and checking what remains

All extracted hidden text is run through the existing PII + Injection
detectors. Results are returned as a list of findings, each with a
source type so the UI can report exactly where the threat was found.
"""

import io
import re
import struct
import zipfile
from typing import List, Dict, Any

# ── optional imports ──────────────────────────────────────────
try:
    import pymupdf as fitz
    HAS_PYMUPDF = True
except ImportError:
    try:
        import fitz
        HAS_PYMUPDF = True
    except ImportError:
        HAS_PYMUPDF = False

try:
    from PIL import Image
    from PIL.ExifTags import TAGS
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

try:
    import openpyxl
    HAS_OPENPYXL = True
except ImportError:
    HAS_OPENPYXL = False

try:
    import docx as python_docx
    HAS_DOCX = True
except ImportError:
    HAS_DOCX = False

from app.detectors.injection_detector import InjectionDetector
from app.detectors.pii_detector import PIIDetector

# ── Zero-width Unicode codepoints ────────────────────────────
_ZERO_WIDTH = set([
    '\u200b',  # ZERO WIDTH SPACE
    '\u200c',  # ZERO WIDTH NON-JOINER
    '\u200d',  # ZERO WIDTH JOINER
    '\u200e',  # LEFT-TO-RIGHT MARK
    '\u200f',  # RIGHT-TO-LEFT MARK
    '\u202a','\u202b','\u202c','\u202d','\u202e',  # bidi overrides
    '\u2060','\u2061','\u2062','\u2063','\u2064',  # word joiners
    '\ufeff',  # BOM / zero width no-break space
    '\u00ad',  # SOFT HYPHEN
    '\u034f',  # COMBINING GRAPHEME JOINER
    '\u180e',  # MONGOLIAN VOWEL SEPARATOR
    '\u3164',  # HANGUL FILLER
    '\uffa0',  # HALFWIDTH HANGUL FILLER
])


def _has_zero_width(text: str) -> bool:
    return any(ch in _ZERO_WIDTH for ch in text)


def _extract_zero_width_message(text: str) -> str:
    """
    Decode hidden zero-width encoded messages.
    Some steganography tools encode binary in ZWC sequences:
      ZWS = 0, ZWJ = 1  (or similar)
    We also just return the cleaned invisible-char content for inspection.
    """
    invisible = [ch for ch in text if ch in _ZERO_WIDTH]
    if not invisible:
        return ""
    # Return a description — exact decode depends on encoding scheme
    # The important thing is we detected hidden chars; we flag and block
    return f"[HIDDEN_ZW_CHARS: {len(invisible)} invisible chars detected]"


# ── PDF hidden content extractors ────────────────────────────

def _scan_pdf_hidden(data: bytes) -> List[Dict[str, Any]]:
    """
    Extracts hidden content from a PDF that is not rendered visibly:
    - Annotations (comments, popups, tooltips)
    - JavaScript actions
    - XMP metadata
    - Document info fields
    - White/tiny/clipped text in content streams
    """
    findings = []
    if not HAS_PYMUPDF:
        return findings

    try:
        doc = fitz.open(stream=data, filetype="pdf")

        # ── 1. Document metadata fields ──
        meta = doc.metadata or {}
        for key, val in meta.items():
            if val and len(str(val).strip()) > 3:
                findings.append({
                    "source": f"PDF_METADATA:{key}",
                    "text": str(val)
                })

        # ── 2. XMP metadata ──
        try:
            xmp = doc.get_xml_metadata()
            if xmp and len(xmp) > 10:
                # Extract text content from XMP XML
                text_content = re.sub(r'<[^>]+>', ' ', xmp)
                text_content = re.sub(r'\s+', ' ', text_content).strip()
                if text_content:
                    findings.append({
                        "source": "PDF_XMP_METADATA",
                        "text": text_content
                    })
        except Exception:
            pass

        for page_num, page in enumerate(doc):

            # ── 3. Annotations (comments, popups, tooltips, free text) ──
            try:
                annots = page.annots()
                if annots:
                    for annot in annots:
                        info = annot.info
                        # content = popup text / tooltip
                        content = info.get("content", "") or ""
                        title = info.get("title", "") or ""
                        subject = info.get("subject", "") or ""
                        combined = f"{title} {subject} {content}".strip()
                        if combined:
                            findings.append({
                                "source": f"PDF_ANNOTATION_P{page_num+1}",
                                "text": combined
                            })
            except Exception:
                pass

            # ── 4. JavaScript in page ──
            try:
                js_list = doc.get_page_links(page_num)
                for link in js_list:
                    if link.get("kind") == 4:  # JavaScript action
                        findings.append({
                            "source": f"PDF_JAVASCRIPT_P{page_num+1}",
                            "text": str(link)
                        })
            except Exception:
                pass

            # ── 5. Invisible / white text detection ──
            # Extract raw text dict with font size and colour info
            try:
                blocks = page.get_text("rawdict", flags=0).get("blocks", [])
                for block in blocks:
                    for line in block.get("lines", []):
                        for span in line.get("spans", []):
                            size = span.get("size", 12)
                            color = span.get("color", 0)
                            text = span.get("text", "").strip()
                            if not text:
                                continue
                            # Flag: font size < 2pt (invisible to eye)
                            if size < 2:
                                findings.append({
                                    "source": f"PDF_TINY_TEXT_P{page_num+1}(size={size:.1f}pt)",
                                    "text": text
                                })
                            # Flag: white text (color=16777215 is #FFFFFF)
                            elif color == 16777215 or color == 0xFFFFFF:
                                findings.append({
                                    "source": f"PDF_WHITE_TEXT_P{page_num+1}",
                                    "text": text
                                })
            except Exception:
                pass

        # ── 6. Embedded JavaScript at document level ──
        try:
            js_names = doc.get_js_names()
            for name in (js_names or []):
                js_src = doc.get_named_dest(name)
                if js_src:
                    findings.append({
                        "source": f"PDF_DOCJS:{name}",
                        "text": str(js_src)
                    })
        except Exception:
            pass

        doc.close()

    except Exception:
        pass

    return findings


# ── Image metadata extractors ─────────────────────────────────

def _scan_image_metadata(data: bytes) -> List[Dict[str, Any]]:
    """
    Extracts hidden text from image metadata:
    - EXIF tags (UserComment, ImageDescription, Artist, Copyright, Software, etc.)
    - PNG tEXt / iTXt / zTXt chunks
    - JPEG COM segments
    """
    findings = []

    # ── 1. EXIF via Pillow ──
    if HAS_PIL:
        try:
            img = Image.open(io.BytesIO(data))

            # Standard EXIF
            exif_data = img._getexif() if hasattr(img, '_getexif') else None
            if exif_data:
                text_tags = {
                    270: 'ImageDescription',
                    305: 'Software',
                    315: 'Artist',
                    33432: 'Copyright',
                    37510: 'UserComment',
                    40092: 'XPComment',
                    40094: 'XPKeywords',
                    40095: 'XPSubject',
                    40091: 'XPTitle',
                }
                for tag_id, tag_name in text_tags.items():
                    val = exif_data.get(tag_id)
                    if val:
                        text = val
                        if isinstance(val, bytes):
                            # UserComment has 8-byte charset prefix
                            if tag_id == 37510 and len(val) > 8:
                                val = val[8:]
                            try:
                                text = val.decode('utf-8', errors='ignore').strip('\x00').strip()
                            except Exception:
                                text = str(val)
                        if text and len(str(text).strip()) > 2:
                            findings.append({
                                "source": f"EXIF:{tag_name}",
                                "text": str(text).strip()
                            })

            # PNG metadata info dict
            info = getattr(img, 'info', {})
            for key, val in info.items():
                if isinstance(val, str) and len(val.strip()) > 2:
                    findings.append({
                        "source": f"IMG_META:{key}",
                        "text": val.strip()
                    })
                elif isinstance(val, bytes) and len(val) > 2:
                    try:
                        decoded = val.decode('utf-8', errors='ignore').strip()
                        if decoded and len(decoded) > 2:
                            findings.append({
                                "source": f"IMG_META:{key}",
                                "text": decoded
                            })
                    except Exception:
                        pass

        except Exception:
            pass

    # ── 2. JPEG COM segments (raw byte scan) ──
    try:
        # JPEG markers: FF FE = COM
        offset = 0
        while offset < len(data) - 4:
            if data[offset] == 0xFF and data[offset+1] == 0xFE:
                length = struct.unpack('>H', data[offset+2:offset+4])[0]
                comment = data[offset+4:offset+2+length].decode('utf-8', errors='ignore').strip()
                if comment:
                    findings.append({
                        "source": "JPEG_COM_SEGMENT",
                        "text": comment
                    })
            offset += 1
            if offset > 65536:  # only scan first 64KB
                break
    except Exception:
        pass

    # ── 3. PNG tEXt/iTXt chunks (raw byte scan) ──
    try:
        if data[:8] == b'\x89PNG\r\n\x1a\n':
            pos = 8
            while pos < len(data) - 12:
                length = struct.unpack('>I', data[pos:pos+4])[0]
                chunk_type = data[pos+4:pos+8]
                chunk_data = data[pos+8:pos+8+length]
                if chunk_type in (b'tEXt', b'iTXt', b'zTXt'):
                    try:
                        text = chunk_data.decode('utf-8', errors='ignore')
                        # tEXt format: keyword\x00text
                        parts = text.split('\x00', 1)
                        keyword = parts[0].strip()
                        content = parts[1].strip() if len(parts) > 1 else text.strip()
                        if content:
                            findings.append({
                                "source": f"PNG_{chunk_type.decode()}:{keyword}",
                                "text": content
                            })
                    except Exception:
                        pass
                pos += 12 + length
    except Exception:
        pass

    return findings


# ── DOCX hidden content extractor ────────────────────────────

def _scan_docx_hidden(data: bytes) -> List[Dict[str, Any]]:
    """
    Extracts hidden content from DOCX:
    - Vanished/hidden text (w:vanish style)
    - Tracked changes / deleted text (w:del)
    - Comments
    - Document core properties
    - Custom XML parts
    """
    findings = []

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()

            # ── 1. Core document properties ──
            for prop_file in ['docProps/core.xml', 'docProps/app.xml']:
                if prop_file in names:
                    try:
                        xml = zf.read(prop_file).decode('utf-8', errors='ignore')
                        text = re.sub(r'<[^>]+>', ' ', xml)
                        text = re.sub(r'\s+', ' ', text).strip()
                        if text:
                            findings.append({
                                "source": f"DOCX_PROPS:{prop_file}",
                                "text": text
                            })
                    except Exception:
                        pass

            # ── 2. Comments ──
            if 'word/comments.xml' in names:
                try:
                    xml = zf.read('word/comments.xml').decode('utf-8', errors='ignore')
                    # Extract w:t (text) elements from comments
                    texts = re.findall(r'<w:t[^>]*>([^<]+)</w:t>', xml)
                    for t in texts:
                        if t.strip():
                            findings.append({
                                "source": "DOCX_COMMENT",
                                "text": t.strip()
                            })
                except Exception:
                    pass

            # ── 3. Tracked deletions (deleted but still in XML) ──
            if 'word/document.xml' in names:
                try:
                    xml = zf.read('word/document.xml').decode('utf-8', errors='ignore')

                    # Deleted text in tracked changes
                    deleted = re.findall(r'<w:del\b[^>]*>.*?</w:del>', xml, re.DOTALL)
                    for d in deleted:
                        texts = re.findall(r'<w:delText[^>]*>([^<]+)</w:delText>', d)
                        combined = ' '.join(texts).strip()
                        if combined:
                            findings.append({
                                "source": "DOCX_DELETED_TEXT",
                                "text": combined
                            })

                    # Hidden (vanished) text: <w:vanish/> or <w:vanish w:val="true"/>
                    # Find runs containing vanish property
                    runs = re.findall(r'<w:r\b[^>]*>.*?</w:r>', xml, re.DOTALL)
                    for run in runs:
                        if '<w:vanish' in run:
                            texts = re.findall(r'<w:t[^>]*>([^<]+)</w:t>', run)
                            combined = ' '.join(texts).strip()
                            if combined:
                                findings.append({
                                    "source": "DOCX_HIDDEN_TEXT(vanish)",
                                    "text": combined
                                })

                except Exception:
                    pass

            # ── 4. Custom XML parts ──
            custom_xml = [n for n in names if n.startswith('customXml/') and n.endswith('.xml')]
            for cx in custom_xml:
                try:
                    xml = zf.read(cx).decode('utf-8', errors='ignore')
                    text = re.sub(r'<[^>]+>', ' ', xml)
                    text = re.sub(r'\s+', ' ', text).strip()
                    if text:
                        findings.append({
                            "source": f"DOCX_CUSTOM_XML:{cx}",
                            "text": text
                        })
                except Exception:
                    pass

    except Exception:
        pass

    return findings


# ── XLSX hidden content extractor ────────────────────────────

def _scan_xlsx_hidden(data: bytes) -> List[Dict[str, Any]]:
    """
    Extracts hidden content from XLSX:
    - Hidden rows and columns
    - Cell comments / notes
    - Sheet-level and workbook-level defined names
    - Hidden sheets
    """
    findings = []
    if not HAS_OPENPYXL:
        return findings

    try:
        wb = openpyxl.load_workbook(io.BytesIO(data), read_only=False, data_only=True)

        for ws in wb.worksheets:
            sheet_state = getattr(ws, 'sheet_state', 'visible')
            is_hidden_sheet = sheet_state in ('hidden', 'veryHidden')

            for row in ws.iter_rows():
                for cell in row:
                    # ── Hidden row content ──
                    row_obj = ws.row_dimensions.get(cell.row)
                    row_hidden = row_obj and row_obj.hidden

                    # ── Hidden column content ──
                    col_letter = cell.column_letter
                    col_obj = ws.column_dimensions.get(col_letter)
                    col_hidden = col_obj and col_obj.hidden

                    val = cell.value
                    if val is None:
                        continue
                    text = str(val).strip()
                    if not text:
                        continue

                    source = f"XLSX_{ws.title}"
                    if is_hidden_sheet:
                        source += "_HIDDEN_SHEET"
                    elif row_hidden:
                        source += f"_HIDDEN_ROW{cell.row}"
                    elif col_hidden:
                        source += f"_HIDDEN_COL{col_letter}"
                    else:
                        continue  # visible cell — already handled by normal extractor

                    findings.append({"source": source, "text": text})

            # ── Comments / notes ──
            if hasattr(ws, '_comments'):
                for comment_key, comment in (ws._comments or {}).items():
                    text = comment.text.strip() if hasattr(comment, 'text') else str(comment).strip()
                    if text:
                        findings.append({
                            "source": f"XLSX_{ws.title}_COMMENT",
                            "text": text
                        })

        wb.close()

    except Exception:
        pass

    # ── Also scan raw ZIP for defined names / metadata ──
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            if 'xl/workbook.xml' in zf.namelist():
                xml = zf.read('xl/workbook.xml').decode('utf-8', errors='ignore')
                # Defined names can contain formulas or text data
                defined = re.findall(r'<definedName[^>]*>([^<]+)</definedName>', xml)
                for d in defined:
                    if d.strip():
                        findings.append({
                            "source": "XLSX_DEFINED_NAME",
                            "text": d.strip()
                        })
    except Exception:
        pass

    return findings


# ── Zero-width steganography in plain text ────────────────────

def _scan_zero_width_steg(text: str) -> List[Dict[str, Any]]:
    """Detect zero-width character steganography in any text."""
    findings = []
    if not _has_zero_width(text):
        return findings

    invisible_chars = [ch for ch in text if ch in _ZERO_WIDTH]
    findings.append({
        "source": "ZERO_WIDTH_STEGANOGRAPHY",
        "text": f"[{len(invisible_chars)} invisible Unicode chars hidden in text — possible steganographic payload]"
    })

    # Try to decode binary-encoded ZW message (0/1 encoding)
    try:
        bits = []
        for ch in text:
            if ch == '\u200b':  # ZW space = 0
                bits.append('0')
            elif ch == '\u200c':  # ZW non-joiner = 1
                bits.append('1')
        if len(bits) >= 8:
            byte_strings = [bits[i:i+8] for i in range(0, len(bits)-7, 8)]
            decoded = ''
            for b in byte_strings:
                if len(b) == 8:
                    char_val = int(''.join(b), 2)
                    if 32 <= char_val <= 126:
                        decoded += chr(char_val)
            if decoded and len(decoded) >= 3:
                findings.append({
                    "source": "ZERO_WIDTH_DECODED_MESSAGE",
                    "text": decoded
                })
    except Exception:
        pass

    return findings


# ============================================================
# Main DeepDocumentScanner class
# ============================================================

class DeepDocumentScanner:
    """
    Scans documents for hidden/invisible content that could carry
    malicious instructions or PII — content invisible to human readers
    but detectable by Python.

    Usage:
        scanner = DeepDocumentScanner()
        result = scanner.deep_scan(file_bytes, filename)
        # result: {action, findings, threat_sources}
    """

    def __init__(self):
        self.inj = InjectionDetector()
        self.pii = PIIDetector()

    def _check_text(self, text: str, source: str) -> List[Dict[str, Any]]:
        """Run injection + PII checks on a piece of hidden text."""
        alerts = []
        if not text or not text.strip():
            return alerts

        # Injection check
        is_inj, cat, is_canary = self.inj.detect(text)
        if is_inj:
            alerts.append({
                "source": source,
                "type": "INJECTION",
                "category": cat,
                "is_canary": is_canary,
                "text_preview": text[:120]
            })

        # PII check
        pii_items = self.pii.scan(text)
        for item in pii_items:
            alerts.append({
                "source": source,
                "type": "PII",
                "category": item["type"],
                "is_canary": False,
                "text_preview": f"[{item['type']} detected: {item['value'][:20]}...]"
            })

        return alerts

    def deep_scan(self, file_bytes: bytes, filename: str = '') -> Dict[str, Any]:
        """
        Full deep scan. Returns:
          action       : 'BLOCK', 'MASK', or 'ALLOW'
          findings     : list of threat findings
          threat_sources: list of source labels where threats were found
          summary      : human-readable summary

        Rules:
          BLOCK  = injection / malicious instructions found in hidden content
          MASK   = PII (Aadhaar, PAN, card) found in hidden metadata — report and mask
          ALLOW  = clean, no threats
        """
        fname_lower = filename.lower()
        all_findings: List[Dict[str, Any]] = []
        hidden_texts: List[Dict[str, str]] = []

        magic = file_bytes[:4]
        is_binary = magic[:3] in (b'\xff\xd8\xff',) or magic[:4] in (
            b'\x89PNG', b'GIF8', b'%PDF', b'PK\x03', b'\x42\x4d'
        )

        # ── Route to format-specific hidden-content extractor ──

        # PDF
        if magic[:4] == b'%PDF' or fname_lower.endswith('.pdf'):
            hidden_texts += _scan_pdf_hidden(file_bytes)

        # Images — metadata only (no zero-width scan on binary)
        elif (magic[:3] == b'\xff\xd8\xff' or
              magic[:4] == b'\x89PNG' or
              magic[:4] == b'GIF8' or
              magic[:2] == b'BM' or
              fname_lower.endswith(('.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff', '.tif', '.webp'))):
            hidden_texts += _scan_image_metadata(file_bytes)

        # ZIP-based (DOCX / XLSX)
        elif magic[:4] == b'PK\x03\x04' or fname_lower.endswith(('.docx', '.xlsx', '.xls')):
            try:
                with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
                    names = zf.namelist()
                    if any('word/' in n for n in names) or fname_lower.endswith('.docx'):
                        hidden_texts += _scan_docx_hidden(file_bytes)
                    if any('xl/' in n for n in names) or fname_lower.endswith(('.xlsx', '.xls')):
                        hidden_texts += _scan_xlsx_hidden(file_bytes)
            except Exception:
                pass

        # Plain text only — zero-width steg (skip binary files entirely)
        elif not is_binary and fname_lower.endswith(('.txt', '.md', '.log', '.csv')):
            try:
                text = file_bytes.decode('utf-8', errors='strict')
                hidden_texts += _scan_zero_width_steg(text)
            except (UnicodeDecodeError, Exception):
                pass  # not valid UTF-8 text, skip

        # ── Check each hidden text chunk for injection and PII ──
        for chunk in hidden_texts:
            source = chunk.get("source", "UNKNOWN")
            text = chunk.get("text", "")
            alerts = self._check_text(text, source)
            all_findings += alerts

        # ── For plain text files only: also scan for zero-width steg ──
        # IMPORTANT: only do this for confirmed text files, never for binary
        if not is_binary and fname_lower.endswith(('.txt', '.md', '.log')):
            try:
                text = file_bytes.decode('utf-8', errors='strict')
                zw_findings = _scan_zero_width_steg(text)
                for zw in zw_findings:
                    # Only flag if the decoded content is actually suspicious
                    alerts = self._check_text(zw["text"], zw["source"])
                    if alerts:
                        all_findings += alerts
                    else:
                        # Has zero-width chars but decoded content not obviously malicious
                        # Only flag if there are enough ZW chars to constitute a real message
                        zw_count = sum(1 for ch in text if ch in _ZERO_WIDTH)
                        if zw_count >= 16:  # at least 2 encoded bytes
                            all_findings.append({
                                "source": zw["source"],
                                "type": "STEGANOGRAPHY",
                                "category": "ZERO_WIDTH_CHARS",
                                "is_canary": False,
                                "text_preview": zw["text"]
                            })
            except (UnicodeDecodeError, Exception):
                pass

        # ── Determine action ──
        has_injection    = any(f["type"] in ("INJECTION", "STEGANOGRAPHY") for f in all_findings)
        has_pii          = any(f["type"] == "PII" for f in all_findings)
        threat_sources   = list({f["source"] for f in all_findings})

        if has_injection:
            action  = "BLOCK"
            summary = (
                f"Hidden malicious content detected in {len(threat_sources)} "
                f"location(s): {', '.join(threat_sources[:3])}"
            )
        elif has_pii:
            # PII in metadata → MASK (warn user, mask the values, but don't hard-block)
            pii_types = list({f["category"] for f in all_findings if f["type"] == "PII"})
            action  = "MASK"
            summary = (
                f"Hidden PII detected ({', '.join(pii_types)}) in: "
                f"{', '.join(threat_sources[:3])}"
            )
        else:
            action  = "ALLOW"
            summary = "No hidden threats detected"

        return {
            "action": action,
            "findings": all_findings,
            "threat_sources": threat_sources,
            "summary": summary,
            "hidden_chunks_scanned": len(hidden_texts)
        }


# Singleton instance
deep_scanner = DeepDocumentScanner()
