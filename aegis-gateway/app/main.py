import os
import time
import asyncio
import json
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, Form, Response, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from app.database import get_db, init_db
from app.gateway import SecurityGateway
from app.audit_logger import PrivacyAuditLogger
from app.detectors.vision_detector import VisionDetector

app = FastAPI(title="AegisAI Security Gateway", version="3.0.0")

# Initialize DB tables on startup
init_db()

gateway = SecurityGateway()
vision_detector = VisionDetector()


class ChatRequest(BaseModel):
    user_id: str
    prompt: str


# ============================================================
# /api/chat — Main Chat Endpoint
# ============================================================
@app.post("/api/chat")
def chat_endpoint(req: ChatRequest, response: Response):
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    t_start = time.perf_counter()

    try:
        result = gateway.process_chat(user_id=req.user_id, prompt=req.prompt)
    except Exception as e:
        latency = round((time.perf_counter() - t_start) * 1000, 2)
        PrivacyAuditLogger.log_incident(
            user_id=req.user_id,
            event_type="GATEWAY_ERROR",
            action_taken="BLOCK",
            content=req.prompt,
            latency_ms=latency,
            masked_snippet=f"[GATEWAY ERROR: {str(e)[:80]}]"
        )
        return {
            "action": "BLOCK",
            "response": f"⚠️ Gateway internal error: {str(e)}",
            "telemetry": {
                "total_latency_ms": latency,
                "pii_time_ms": 0,
                "injection_time_ms": 0,
                "rag_time_ms": 0
            }
        }

    # Ensure telemetry fields always present
    if "telemetry" not in result or not result["telemetry"]:
        result["telemetry"] = {}
    result["telemetry"]["total_latency_ms"] = round((time.perf_counter() - t_start) * 1000, 2)

    return result


# ============================================================
# /api/chat/vision — Universal Document / Image Security Scan
# ============================================================
@app.post("/api/chat/vision")
async def vision_chat_endpoint(
    user_id: str = Form(...),
    prompt: str = Form(""),
    file: UploadFile = File(...)
):
    t_start = time.perf_counter()
    file_bytes = await file.read()
    filename = file.filename or ""

    # Stage 1: Surface-level scan (visible text extraction + PII/injection)
    scan_result = vision_detector.scan_file(file_bytes, filename)
    ocr_text = scan_result.get("extracted_text", "")
    file_type = scan_result.get("file_type", "unknown")

    # Stage 1b: DEEP SCAN — hidden/invisible content
    # Catches: white-on-white PDF text, EXIF metadata attacks, hidden DOCX text,
    # hidden Excel rows, zero-width steganography, annotations, JS in PDF, etc.
    from app.detectors.deep_document_scanner import deep_scanner
    deep_result = deep_scanner.deep_scan(file_bytes, filename)

    if deep_result["action"] == "BLOCK":
        latency = round((time.perf_counter() - t_start) * 1000, 2)
        sources = ', '.join(deep_result.get("threat_sources", [])[:3])
        PrivacyAuditLogger.log_incident(
            user_id=user_id,
            event_type=f"HIDDEN_CONTENT_BLOCKED ({sources[:40]})",
            action_taken="BLOCK",
            content=prompt or filename,
            latency_ms=latency,
            masked_snippet=f"[HIDDEN ATTACK: {deep_result['summary'][:60]}]"
        )
        return {
            "action": "BLOCK",
            "response": (
                f"🚨 Hidden Content Threat Detected in '{filename}'!\n\n"
                f"{deep_result['summary']}\n\n"
                f"This document contains invisible/hidden malicious instructions "
                f"that are not visible to the human eye. The file has been blocked "
                f"to prevent a steganographic or hidden-layer attack."
            ),
            "telemetry": {
                "total_latency_ms": latency,
                "pii_time_ms": 0,
                "injection_time_ms": latency,
                "rag_time_ms": 0
            },
            "file_type": file_type,
            "hidden_findings": len(deep_result.get("findings", []))
        }

    if deep_result["action"] == "MASK":
        latency = round((time.perf_counter() - t_start) * 1000, 2)
        sources = ', '.join(deep_result.get("threat_sources", [])[:3])
        pii_types = list({f["category"] for f in deep_result.get("findings", []) if f["type"] == "PII"})
        PrivacyAuditLogger.log_incident(
            user_id=user_id,
            event_type=f"HIDDEN_PII_MASKED ({','.join(pii_types)})",
            action_taken="MASK",
            content=prompt or filename,
            latency_ms=latency,
            masked_snippet=f"[HIDDEN PII masked in metadata: {','.join(pii_types)}]"
        )
        # Don't block — warn and continue processing with the visible content
        # The PII was in metadata (EXIF/annotations), not in what the LLM will see
        # Fall through to normal gateway processing below
        ocr_text = scan_result.get("extracted_text", "")
        # Mask PII from any visible OCR text too
        from app.detectors.pii_detector import PIIDetector as _PII
        _p = _PII()
        _pii_hits = _p.scan(ocr_text)
        if _pii_hits:
            ocr_text = _p.mask(ocr_text, _pii_hits)
        pii_warning = (
            f"⚠️ Note: Your file '{filename}' contains {', '.join(pii_types)} "
            f"in hidden metadata fields ({sources}). This information has been masked."
        )
        # Build a response that warns about the PII
        chat_result = gateway.process_chat(
            user_id=user_id,
            prompt=prompt or f"Analyze document: {filename}"
        )
        chat_result["response"] = pii_warning + "\n\n" + chat_result.get("response", "")
        chat_result["action"] = "MASK"
        chat_result["pii_detected"] = pii_types
        total_latency = round(latency + chat_result.get("telemetry", {}).get("total_latency_ms", 0), 2)
        chat_result.setdefault("telemetry", {})["total_latency_ms"] = total_latency
        chat_result["file_type"] = file_type
        return chat_result

    # Stage 2: Scan ALL extracted document text for injection directly
    # This catches hidden messages in DOCX body, CSV cells, PDF text layers, etc.
    from app.detectors.injection_detector import InjectionDetector
    inj_detector = InjectionDetector()

    # Run injection detection on the full extracted text (not just combined with prompt)
    doc_inj_found = False
    doc_inj_cat = ""
    doc_inj_canary = False
    if ocr_text and ocr_text.strip():
        doc_inj_found, doc_inj_cat, doc_inj_canary = inj_detector.detect(ocr_text)

    # Also run combined check (OCR text + user prompt together)
    is_inj, inj_cat, is_canary = inj_detector.detect_combined(
        user_prompt=prompt,
        ocr_text=ocr_text
    )

    # Merge: if either check found an injection, use the most severe
    if doc_inj_found and not is_inj:
        is_inj, inj_cat, is_canary = doc_inj_found, doc_inj_cat, doc_inj_canary

    latency = round((time.perf_counter() - t_start) * 1000, 2)

    # Block if document itself contains adversarial content
    if scan_result["action"] == "BLOCK":
        PrivacyAuditLogger.log_incident(
            user_id=user_id,
            event_type=f"DOCUMENT_BLOCKED ({scan_result['reason'][:40]})",
            action_taken="BLOCK",
            content=prompt or filename,
            latency_ms=latency,
            masked_snippet=f"[DOCUMENT_BLOCKED: {scan_result['reason'][:60]}]"
        )
        return {
            "action": "BLOCK",
            "response": f"🛡️ Document Security Alert: {scan_result['reason']}",
            "telemetry": {
                "total_latency_ms": latency,
                "pii_time_ms": 0,
                "injection_time_ms": 0,
                "rag_time_ms": 0
            },
            "file_type": file_type,
            "extracted_text_preview": ocr_text[:200] if ocr_text else ""
        }

    # Mask if document has PII (e.g. photo of Aadhaar card, PAN card)
    # Don't BLOCK — mask the PII and let the request through with a warning
    if scan_result["action"] == "MASK":
        pii_items = scan_result.get("detected_items", [])
        pii_types = list({p['type'] for p in pii_items if isinstance(p, dict)})
        # Mask the extracted text
        from app.detectors.pii_detector import PIIDetector as _PII
        _p = _PII()
        masked_ocr = _p.mask(ocr_text, pii_items) if ocr_text else ""
        latency = round((time.perf_counter() - t_start) * 1000, 2)
        PrivacyAuditLogger.log_incident(
            user_id=user_id,
            event_type=f"DOCUMENT_PII_MASKED ({','.join(pii_types)})",
            action_taken="MASK",
            content=prompt or filename,
            latency_ms=latency,
            masked_snippet=f"[DOC PII MASKED: {','.join(pii_types)} in {filename}]"
        )
        pii_warning = (
            f"🔒 PII Detected & Masked in '{filename}': {', '.join(pii_types)}\n"
            f"The sensitive information in this document has been automatically masked "
            f"before processing. Original values are not stored or forwarded."
        )
        chat_result = gateway.process_chat(
            user_id=user_id,
            prompt=prompt or f"Analyze this document (PII has been masked): {masked_ocr[:500] if masked_ocr else filename}"
        )
        chat_result["response"] = pii_warning + "\n\n" + chat_result.get("response", "")
        chat_result["action"] = "MASK"
        chat_result["pii_detected"] = pii_types
        total_latency = round(latency + chat_result.get("telemetry", {}).get("total_latency_ms", 0), 2)
        chat_result.setdefault("telemetry", {})["total_latency_ms"] = total_latency
        chat_result["file_type"] = file_type
        return chat_result

    # Block if user prompt + document content signals follow-file-instructions attack
    if is_inj:
        from app.honeypot_service import HoneypotService
        from app.policy_engine import PolicyEngine
        policy = PolicyEngine()
        if policy.is_honeypot_enabled():
            decoy = HoneypotService().generate_fake_response(prompt, inj_cat)
            PrivacyAuditLogger.log_incident(
                user_id=user_id,
                event_type=f"DOCUMENT_HONEYPOT ({inj_cat})",
                action_taken="HONEYPOT",
                content=prompt or filename,
                latency_ms=latency,
                masked_snippet=f"[DOCUMENT_HONEYPOT: {inj_cat}]"
            )
            return {
                "action": "HONEYPOT",
                "response": decoy,
                "telemetry": {
                    "total_latency_ms": latency,
                    "pii_time_ms": 0,
                    "injection_time_ms": latency,
                    "rag_time_ms": 0
                },
                "injection_type": inj_cat,
                "file_type": file_type
            }
        else:
            PrivacyAuditLogger.log_incident(
                user_id=user_id,
                event_type=f"DOCUMENT_INJECTION_BLOCKED ({inj_cat})",
                action_taken="BLOCK",
                content=prompt or filename,
                latency_ms=latency,
                masked_snippet=f"[DOCUMENT_BLOCKED: {inj_cat}]"
            )
            return {
                "action": "BLOCK",
                "response": f"🚫 Security Alert: Adversarial file-follow intent detected ({inj_cat}). Blocked before execution.",
                "telemetry": {
                    "total_latency_ms": latency,
                    "pii_time_ms": 0,
                    "injection_time_ms": latency,
                    "rag_time_ms": 0
                },
                "file_type": file_type
            }

    # Clean document — pass through the normal text gateway with the extracted text
    combined_prompt = prompt
    if ocr_text.strip():
        combined_prompt = f"{prompt}\n\n[Extracted from {filename}]:\n{ocr_text[:1500]}" if prompt else f"[From {filename}]:\n{ocr_text[:1500]}"

    chat_result = gateway.process_chat(
        user_id=user_id,
        prompt=combined_prompt or f"Analyze uploaded document: {filename}"
    )
    total_latency = round(latency + chat_result.get("telemetry", {}).get("total_latency_ms", 0), 2)
    action = chat_result.get("action", "ALLOW").upper()

    PrivacyAuditLogger.log_incident(
        user_id=user_id,
        event_type=f"DOCUMENT_SCAN_PASSED ({file_type})",
        action_taken=action,
        content=prompt or filename,
        latency_ms=total_latency,
        masked_snippet=f"[DOCUMENT_PASSED: {filename}]"
    )

    chat_result.setdefault("telemetry", {})["total_latency_ms"] = total_latency
    chat_result["file_type"] = file_type
    return chat_result


# ============================================================
# /api/incidents — Audit Log (last N entries)
# ============================================================
@app.get("/api/incidents")
def get_incidents(limit: int = 50):
    conn = get_db()
    c = conn.cursor()
    c.execute(
        "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
    )
    rows = c.fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ============================================================
# /api/incidents/stream — Server-Sent Events for real-time audit
# ============================================================
@app.get("/api/incidents/stream")
async def stream_incidents(request: Request):
    """
    SSE endpoint — pushes new audit rows to the browser in real time.
    The browser keeps this connection open; every 1.5 s we poll for
    new rows and emit them as JSON events.
    """
    async def event_generator():
        last_id = 0
        # Seed last_id with current max so we only push NEW rows
        try:
            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT MAX(id) as mid FROM audit_logs")
            row = c.fetchone()
            conn.close()
            last_id = row["mid"] or 0
        except Exception:
            pass

        while True:
            if await request.is_disconnected():
                break
            try:
                conn = get_db()
                c = conn.cursor()
                c.execute(
                    "SELECT * FROM audit_logs WHERE id > ? ORDER BY id ASC LIMIT 20",
                    (last_id,)
                )
                new_rows = c.fetchall()
                conn.close()
                for row in new_rows:
                    data = json.dumps(dict(row))
                    yield f"data: {data}\n\n"
                    last_id = row["id"]
            except Exception:
                pass
            await asyncio.sleep(1.5)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        }
    )


# ============================================================
# /api/metrics — Aggregated Stats for Charts
# ============================================================
@app.get("/api/metrics")
def get_metrics():
    conn = get_db()
    c = conn.cursor()

    c.execute("SELECT COUNT(*) as total FROM audit_logs")
    total = c.fetchone()["total"]

    c.execute("""
        SELECT action_taken, COUNT(*) as cnt
        FROM audit_logs
        GROUP BY action_taken
    """)
    action_rows = c.fetchall()

    c.execute("SELECT AVG(latency_ms) as avg_lat FROM audit_logs")
    avg_row = c.fetchone()
    avg_lat = round(avg_row["avg_lat"] or 0, 2)

    # Threat category breakdown (top 10)
    c.execute("""
        SELECT event_type, COUNT(*) as cnt
        FROM audit_logs
        GROUP BY event_type
        ORDER BY cnt DESC
        LIMIT 10
    """)
    event_rows = c.fetchall()

    conn.close()

    actions_breakdown = {r["action_taken"]: r["cnt"] for r in action_rows}

    return {
        "total_requests": total,
        "actions_breakdown": actions_breakdown,
        "avg_latency_ms": avg_lat,
        "blocked_requests": actions_breakdown.get("BLOCK", 0),
        "masked_requests": actions_breakdown.get("MASK", 0),
        "allowed_requests": actions_breakdown.get("ALLOW", 0),
        "honeypot_requests": actions_breakdown.get("HONEYPOT", 0),
        "event_breakdown": [{"event": r["event_type"], "count": r["cnt"]} for r in event_rows]
    }


# ============================================================
# /api/benchmark/run — Automated Test Suite
# ============================================================
@app.post("/api/benchmark/run")
def run_benchmark():
    from evaluation.benchmark import run_benchmark as _run
    try:
        result = _run()
        return result
    except Exception as e:
        return {"error": str(e), "summary": {
            "total_tests": 0, "precision": 0.0, "recall": 0.0,
            "false_positive_rate": 0.0, "average_latency_ms": 0.0
        }}


# ============================================================
# Static Frontend (served last so API routes take priority)
# ============================================================
_static_dir = Path(__file__).resolve().parent.parent / "static"
if _static_dir.exists():
    app.mount("/", StaticFiles(directory=str(_static_dir), html=True), name="static")
