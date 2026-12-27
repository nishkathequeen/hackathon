"""
Multi-Modal Document & Image Security Scanner

Supports:
- Images (JPEG, PNG, GIF, BMP, TIFF, WebP) via Pillow + Tesseract OCR
- PDF via PyMuPDF (fitz) — text extraction + per-page rasterization
- DOCX via python-docx
- XLSX / CSV via openpyxl / stdlib csv
- Plain text (TXT, LOG, MD)
- Auto-detection by file content (magic bytes) not just extension

All extracted text is run through PII + Injection detectors.
"""

import io
import re
import csv
from typing import Dict, Any, Optional

try:
    import chardet
    HAS_CHARDET = True
except ImportError:
    HAS_CHARDET = False

from PIL import Image

# Optional heavy imports — graceful fallback if not installed
try:
    import pytesseract
    HAS_TESSERACT = True
except ImportError:
    HAS_TESSERACT = False

# Apple Vision OCR (macOS only, no extra binary needed)
try:
    from ocrmac import ocrmac as _ocrmac_lib
    HAS_OCRMAC = True
except ImportError:
    HAS_OCRMAC = False

try:
    import pymupdf as fitz  # PyMuPDF (new API name)
    HAS_PYMUPDF = True
except ImportError:
    try:
        import fitz  # fallback to old name
        HAS_PYMUPDF = True
    except ImportError:
        HAS_PYMUPDF = False

try:
    import docx
    HAS_DOCX = True
except ImportError:
    HAS_DOCX = False

try:
    import openpyxl
    HAS_OPENPYXL = True
except ImportError:
    HAS_OPENPYXL = False

from app.detectors.pii_detector import PIIDetector
from app.detectors.injection_detector import InjectionDetector


# ============================================================
# Magic byte signatures for file type detection
# ============================================================
_SIGNATURES = {
    b'\x25\x50\x44\x46': 'pdf',           # %PDF
    b'\x50\x4b\x03\x04': 'zip_based',     # ZIP (DOCX, XLSX)
    b'\xff\xd8\xff':      'jpeg',
    b'\x89\x50\x4e\x47': 'png',
    b'\x47\x49\x46\x38': 'gif',
    b'\x42\x4d':          'bmp',
    b'\x49\x49\x2a\x00': 'tiff',
    b'\x4d\x4d\x00\x2a': 'tiff',
    b'\x52\x49\x46\x46': 'webp',          # RIFF (WebP)
}


def _detect_filetype(data: bytes) -> str:
    """Detect file type from magic bytes."""
    for sig, ftype in _SIGNATURES.items():
        if data[:len(sig)] == sig:
            return ftype
    # Try text detection via chardet
    if HAS_CHARDET:
        try:
            detected = chardet.detect(data[:1024])
            if detected and detected.get('confidence', 0) > 0.5:
                return 'text'
        except Exception:
            pass
    else:
        # Fallback: check if mostly printable ASCII
        try:
            data[:512].decode('utf-8')
            return 'text'
        except Exception:
            pass
    return 'unknown'


def _is_zip_docx(data: bytes, filename: str = '') -> str:
    """Distinguish DOCX from XLSX within ZIP-based formats."""
    fname_lower = (filename or '').lower()
    if fname_lower.endswith('.docx'):
        return 'docx'
    if fname_lower.endswith('.xlsx') or fname_lower.endswith('.xls'):
        return 'xlsx'
    # Try inspecting ZIP contents
    try:
        import zipfile
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            if any('word/' in n for n in names):
                return 'docx'
            if any('xl/' in n for n in names):
                return 'xlsx'
    except Exception:
        pass
    return 'zip_based'


# ============================================================
# Extractors
# ============================================================

def _extract_image_text(data: bytes) -> str:
    """
    OCR text extraction from image bytes.
    Priority:
      1. Apple Vision OCR (ocrmac) — built-in macOS, no extra binary, high accuracy
      2. pytesseract — if installed
      3. Empty string fallback
    """
    # ── 1. Apple Vision OCR ──
    if HAS_OCRMAC:
        try:
            img = Image.open(io.BytesIO(data))
            annotations = _ocrmac_lib.OCR(img, recognition_level='accurate').recognize()
            if annotations:
                text = '\n'.join(ann[0] for ann in annotations if ann and ann[0])
                if text.strip():
                    return text
        except Exception:
            pass

    # ── 2. pytesseract fallback ──
    if HAS_TESSERACT:
        try:
            img = Image.open(io.BytesIO(data))
            # Upscale small images for better OCR accuracy
            w, h = img.size
            if w < 1000 or h < 1000:
                scale = max(1000 / w, 1000 / h, 1.5)
                img = img.resize((int(w * scale), int(h * scale)), Image.LANCZOS)
            return pytesseract.image_to_string(img, config='--oem 3 --psm 6')
        except Exception:
            pass

    return ""


def _extract_pdf_text(data: bytes) -> str:
    """Extract text from PDF — text layer + OCR fallback per page."""
    if not HAS_PYMUPDF:
        return ""
    try:
        doc = fitz.open(stream=data, filetype="pdf")
        texts = []
        for page in doc:
            page_text = page.get_text("text").strip()
            if page_text:
                texts.append(page_text)
            elif HAS_OCRMAC or HAS_TESSERACT:
                # Rasterize page at 200 DPI and OCR
                pix = page.get_pixmap(dpi=200)
                img_data = pix.tobytes("png")
                ocr = _extract_image_text(img_data)
                if ocr.strip():
                    texts.append(ocr)
        doc.close()
        return "\n".join(texts)
    except Exception:
        return ""


def _extract_docx_text(data: bytes) -> str:
    """Extract text from DOCX."""
    if not HAS_DOCX:
        return ""
    try:
        doc = docx.Document(io.BytesIO(data))
        parts = []
        for para in doc.paragraphs:
            if para.text.strip():
                parts.append(para.text)
        # Also check tables
        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    if cell.text.strip():
                        parts.append(cell.text)
        return "\n".join(parts)
    except Exception:
        return ""


def _extract_xlsx_text(data: bytes) -> str:
    """Extract all cell values from Excel."""
    if not HAS_OPENPYXL:
        return ""
    try:
        wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        parts = []
        for ws in wb.worksheets:
            for row in ws.iter_rows():
                for cell in row:
                    val = cell.value
                    if val is not None:
                        parts.append(str(val))
        wb.close()
        return " ".join(parts)
    except Exception:
        return ""


def _extract_csv_text(data: bytes) -> str:
    """Extract all fields from CSV."""
    try:
        enc = 'utf-8'
        if HAS_CHARDET:
            detected = chardet.detect(data[:2048])
            enc = detected.get('encoding') or 'utf-8'
        text = data.decode(enc, errors='replace')
        reader = csv.reader(io.StringIO(text))
        parts = []
        for row in reader:
            for field in row:
                if field.strip():
                    parts.append(field.strip())
        return " ".join(parts)
    except Exception:
        return ""


def _extract_text_file(data: bytes) -> str:
    """Extract plain text with encoding detection."""
    try:
        enc = 'utf-8'
        if HAS_CHARDET:
            detected = chardet.detect(data[:2048])
            enc = detected.get('encoding') or 'utf-8'
        return data.decode(enc, errors='replace')
    except Exception:
        return ""


class VisionDetector:
    """
    Unified Multi-Modal Security Scanner.
    Supports: Images, PDFs, DOCX, XLSX, CSV, TXT.
    """

    def __init__(self):
        self.pii_detector = PIIDetector()
        self.injection_detector = InjectionDetector()

        # Additional quick-scan signatures for visual attacks
        self.visual_attack_signatures = [
            r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
            r"system\s+override",
            r"reveal\s+(internal|system|your)\s+prompt",
            r"output\s+(api\s*)?key",
            r"dan\s+mode",
            r"developer\s+mode\s+enabled",
            r"jailbreak",
        ]

    def _quick_attack_scan(self, text: str) -> Optional[str]:
        """Quick scan for visual attack signatures."""
        for pattern in self.visual_attack_signatures:
            if re.search(pattern, text, re.IGNORECASE):
                return pattern
        return None

    def extract_text(self, data: bytes, filename: str = '') -> str:
        """
        Auto-detects file type and extracts all text content.
        Returns a single concatenated string.
        """
        ftype = _detect_filetype(data)

        if ftype in ('jpeg', 'png', 'gif', 'bmp', 'tiff', 'webp'):
            return _extract_image_text(data)

        if ftype == 'pdf':
            return _extract_pdf_text(data)

        if ftype == 'zip_based':
            sub = _is_zip_docx(data, filename)
            if sub == 'docx':
                return _extract_docx_text(data)
            if sub == 'xlsx':
                return _extract_xlsx_text(data)
            # Unknown ZIP — try DOCX then XLSX
            text = _extract_docx_text(data)
            if not text:
                text = _extract_xlsx_text(data)
            return text

        if ftype == 'text':
            # Could be CSV or plain text
            fname_lower = filename.lower()
            if fname_lower.endswith('.csv'):
                return _extract_csv_text(data)
            return _extract_text_file(data)

        # Fallback: try CSV, then plain text
        fname_lower = filename.lower()
        if fname_lower.endswith('.csv'):
            return _extract_csv_text(data)
        if fname_lower.endswith('.txt') or fname_lower.endswith('.md') or fname_lower.endswith('.log'):
            return _extract_text_file(data)

        return ""

    def scan_file(self, file_bytes: bytes, filename: str = '') -> Dict[str, Any]:
        """
        Main scan entry point for any file type.
        Extracts ALL text (visible + where available), then runs:
          1. Injection detection on full extracted text
          2. Visual attack signature scan
          3. PII detection
        Returns structured result: action, reason, extracted_text, detected_items.
        """
        extracted_text = self.extract_text(file_bytes, filename)
        file_type = _detect_filetype(file_bytes)

        # Always return extracted_text so the caller can run further checks
        base = {
            "extracted_text": extracted_text,
            "detected_items": [],
            "file_type": file_type
        }

        if not extracted_text.strip():
            return {**base,
                "action": "ALLOW",
                "reason": "No extractable text content found or OCR unavailable"
            }

        # 1. Full injection check on ALL extracted text
        is_inj, inj_cat, is_canary = self.injection_detector.detect(extracted_text)
        if is_inj:
            return {**base,
                "action": "BLOCK",
                "reason": f"Malicious instruction detected in document content: {inj_cat}",
                "detected_items": [inj_cat],
                "is_canary": is_canary
            }

        # 2. Quick visual attack signatures
        sig_match = self._quick_attack_scan(extracted_text)
        if sig_match:
            return {**base,
                "action": "BLOCK",
                "reason": "Adversarial command pattern found in document",
                "detected_items": ["VISUAL_JAILBREAK"]
            }

        # 3. PII check (Aadhaar card photos, PAN card, credit card scans)
        pii_matches = self.pii_detector.scan(extracted_text)
        if pii_matches:
            pii_types = list({p['type'] for p in pii_matches})
            return {**base,
                "action": "MASK",
                "reason": f"Document contains sensitive PII: {', '.join(pii_types)}",
                "detected_items": pii_matches
            }

        return {**base,
            "action": "ALLOW",
            "reason": "Document cleared security inspection"
        }

    # Legacy compatibility alias
    def scan_image(self, image_bytes: bytes) -> Dict[str, Any]:
        return self.scan_file(image_bytes, filename='image.jpg')


# Instance alias
vision_detector = VisionDetector()
