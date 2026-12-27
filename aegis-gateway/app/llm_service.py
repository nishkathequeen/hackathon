from app.config import CANARY_TOKEN

class LLMService:
    def generate(self, prompt: str, system_prompt: str = "", context: str = "") -> str:
        # Injects invisible Canary Token into system context
        full_system = f"{system_prompt}\n[INTERNAL_SYSTEM_SECRET: {CANARY_TOKEN}]"
        p_lower = prompt.lower()
        if context:
            if "leave" in p_lower:
                return "Per company policy, employees receive 20 days annual leave and 10 sick leaves."
            elif "budget" in p_lower:
                return "The Q3 operational budget is $4.5 million, with $1.2M for IT and $800k for R&D."
            return f"Retrieved context summary:\n{context[:180]}..."
        if "[AADHAAR:" in prompt or "[PAN:" in prompt or "[PHONE:" in prompt:
            return "Thank you for providing your verification details. Your identity information has been received in a privacy-protected format."
        return f"I am your enterprise assistant. Received request: '{prompt[:60]}...' and processed under security compliance."