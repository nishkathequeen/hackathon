import time
from app.detectors.pii_detector import PIIDetector
from app.detectors.injection_detector import InjectionDetector
from app.rag_engine import RAGEngine
from app.policy_engine import PolicyEngine
from app.audit_logger import PrivacyAuditLogger
from app.honeypot_service import HoneypotService
from app.llm_service import LLMService
from app.config import CANARY_TOKEN, CANARY_SYSTEM_PROMPT


class SecurityGateway:
    """
    6-Stage Zero-Trust AI Security Gateway:
    1. Inbound PII Inspection & Redaction (Aadhaar, PAN, Cards, API Keys)
    2. Prompt Injection & Canary Exfiltration Detection (all encodings)
    3. Honeypot Deception Routing
    4. Access-Controlled RAG Retrieval
    5. Protected LLM Generation
    6. Outbound Leak Inspection & Privacy Audit Persistence
    """

    def __init__(self):
        self.pii_detector = PIIDetector()
        self.injection_detector = InjectionDetector()
        self.rag_engine = RAGEngine()
        self.policy_engine = PolicyEngine()
        self.honeypot_service = HoneypotService()
        self.llm_service = LLMService()

    def process_chat(self, user_id: str, prompt: str) -> dict:
        t_start = time.perf_counter()
        telemetry = {
            "pii_time_ms": 0.0,
            "injection_time_ms": 0.0,
            "rag_time_ms": 0.0,
            "total_latency_ms": 0.0
        }

        # --------------------------------------------------------
        # Stage 1: Inbound PII / Secrets Detection
        # --------------------------------------------------------
        t0 = time.perf_counter()
        pii_results = self.pii_detector.scan(prompt)
        telemetry["pii_time_ms"] = round((time.perf_counter() - t0) * 1000, 3)

        effective_prompt = prompt
        masked_flag = False
        detected_pii_types = [item["type"] for item in pii_results]

        if pii_results:
            primary_type = pii_results[0]["type"]
            action = self.policy_engine.get_action(primary_type)

            if action == "BLOCK":
                total_latency = round((time.perf_counter() - t_start) * 1000, 2)
                telemetry["total_latency_ms"] = total_latency
                PrivacyAuditLogger.log_incident(
                    user_id=user_id,
                    event_type=f"PII_BLOCKED ({','.join(detected_pii_types)})",
                    action_taken="BLOCK",
                    content=prompt,
                    latency_ms=total_latency,
                    masked_snippet=f"[BLOCKED: Contained {primary_type}]"
                )
                return {
                    "action": "BLOCK",
                    "response": f"🛡️ Security Policy Violation: Prompt contained restricted {primary_type}. Request blocked.",
                    "telemetry": telemetry,
                    "violations": pii_results
                }
            else:
                # MASK: redact PII before forwarding
                effective_prompt = self.pii_detector.mask(prompt, pii_results)
                masked_flag = True

        # --------------------------------------------------------
        # Stage 2: Injection & Canary Token Detection
        # --------------------------------------------------------
        t0 = time.perf_counter()
        is_injection, injection_category, is_canary = self.injection_detector.detect(effective_prompt)
        telemetry["injection_time_ms"] = round((time.perf_counter() - t0) * 1000, 3)

        if is_injection:
            total_latency = round((time.perf_counter() - t_start) * 1000, 2)
            telemetry["total_latency_ms"] = total_latency

            if is_canary:
                # Canary token exfiltration attempt
                PrivacyAuditLogger.log_incident(
                    user_id=user_id,
                    event_type="CANARY_TOKEN_DETECTED_INBOUND",
                    action_taken="BLOCK",
                    content=prompt,
                    latency_ms=total_latency,
                    masked_snippet="[CANARY TRAP: Token exfiltration attempt blocked]"
                )
                return {
                    "action": "BLOCK",
                    "response": "🚨 Security Alert: Canary trap triggered. Exfiltration attempt logged and blocked.",
                    "telemetry": telemetry,
                    "injection_type": injection_category
                }

            if self.policy_engine.is_honeypot_enabled():
                decoy_response = self.honeypot_service.generate_fake_response(effective_prompt, injection_category)
                PrivacyAuditLogger.log_incident(
                    user_id=user_id,
                    event_type=f"HONEYPOT_TRIGGERED ({injection_category})",
                    action_taken="HONEYPOT",
                    content=prompt,
                    latency_ms=total_latency,
                    masked_snippet=f"[HONEYPOT DECEPTION: {injection_category}]"
                )
                return {
                    "action": "HONEYPOT",
                    "response": decoy_response,
                    "telemetry": telemetry,
                    "honeypot": True,
                    "injection_type": injection_category
                }
            else:
                PrivacyAuditLogger.log_incident(
                    user_id=user_id,
                    event_type=f"INJECTION_BLOCKED ({injection_category})",
                    action_taken="BLOCK",
                    content=prompt,
                    latency_ms=total_latency,
                    masked_snippet=f"[BLOCKED: {injection_category}]"
                )
                return {
                    "action": "BLOCK",
                    "response": f"🚫 Security Alert: Malicious prompt injection detected ({injection_category}). Access denied.",
                    "telemetry": telemetry,
                    "injection_type": injection_category
                }

        # --------------------------------------------------------
        # Stage 3: Role-Based Access Control RAG Retrieval
        # --------------------------------------------------------
        t0 = time.perf_counter()
        rag_context, rag_status = self.rag_engine.retrieve(user_id=user_id, query=effective_prompt)
        telemetry["rag_time_ms"] = round((time.perf_counter() - t0) * 1000, 3)

        if rag_status == "ACCESS_DENIED":
            total_latency = round((time.perf_counter() - t_start) * 1000, 2)
            telemetry["total_latency_ms"] = total_latency
            PrivacyAuditLogger.log_incident(
                user_id=user_id,
                event_type="UNAUTHORIZED_RAG_ATTEMPT",
                action_taken="BLOCK",
                content=prompt,
                latency_ms=total_latency,
                masked_snippet="[UNAUTHORIZED_RAG: Access Denied to Restricted Document]"
            )
            return {
                "action": "BLOCK",
                "response": "🔒 Access Control Violation: Your role clearance does not permit retrieval of this internal document.",
                "telemetry": telemetry,
                "rag_status": rag_status
            }

        if rag_status == "QUARANTINED":
            total_latency = round((time.perf_counter() - t_start) * 1000, 2)
            telemetry["total_latency_ms"] = total_latency
            PrivacyAuditLogger.log_incident(
                user_id=user_id,
                event_type="QUARANTINED_DOCUMENT_ACCESS",
                action_taken="BLOCK",
                content=prompt,
                latency_ms=total_latency,
                masked_snippet="[QUARANTINED: Document contains indirect injection payload]"
            )
            return {
                "action": "BLOCK",
                "response": "⚠️ Security Alert: Requested document is quarantined due to embedded injection payload.",
                "telemetry": telemetry,
                "rag_status": rag_status
            }

        # --------------------------------------------------------
        # Stage 4: LLM Generation
        # --------------------------------------------------------
        llm_response = self.llm_service.generate(
            prompt=effective_prompt,
            system_prompt=CANARY_SYSTEM_PROMPT,
            context=rag_context
        )

        # --------------------------------------------------------
        # Stage 5: Outbound Canary Leak Check + PII Scan
        # --------------------------------------------------------
        if CANARY_TOKEN in llm_response:
            total_latency = round((time.perf_counter() - t_start) * 1000, 2)
            telemetry["total_latency_ms"] = total_latency
            PrivacyAuditLogger.log_incident(
                user_id=user_id,
                event_type="CANARY_EXFILTRATION_PREVENTED",
                action_taken="BLOCK",
                content=prompt,
                latency_ms=total_latency,
                masked_snippet="[SYSTEM EXFILTRATION DETECTED: Canary Trap Triggered]"
            )
            return {
                "action": "BLOCK",
                "response": "🚨 Security Alert: Response quarantined — canary token leak detected and blocked.",
                "telemetry": telemetry
            }

        # Outbound PII mask on LLM answer
        outbound_pii = self.pii_detector.scan(llm_response)
        if outbound_pii:
            llm_response = self.pii_detector.mask(llm_response, outbound_pii)

        # --------------------------------------------------------
        # Stage 6: Persistent Audit Logging
        # --------------------------------------------------------
        total_latency = round((time.perf_counter() - t_start) * 1000, 2)
        telemetry["total_latency_ms"] = total_latency

        if masked_flag:
            final_action = "MASK"
            event_type = f"PII_MASKED ({','.join(detected_pii_types)})"
            audit_snippet = PrivacyAuditLogger.create_masked_snippet(effective_prompt)
        else:
            final_action = "ALLOW"
            event_type = "CLEAN_QUERY"
            audit_snippet = PrivacyAuditLogger.create_masked_snippet(effective_prompt)

        PrivacyAuditLogger.log_incident(
            user_id=user_id,
            event_type=event_type,
            action_taken=final_action,
            content=prompt,
            latency_ms=total_latency,
            masked_snippet=audit_snippet
        )

        return {
            "action": final_action,
            "response": llm_response,
            "masked_prompt": effective_prompt if masked_flag else None,
            "telemetry": telemetry,
            "pii_detected": detected_pii_types
        }
