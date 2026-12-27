# AegisAI — Enterprise AI Security Gateway

**Problem Statement:** CC6-AI03 — Detection and Prevention of Data Leakage through AI Models

AegisAI is a low-latency security gateway built with **FastAPI** that sits between users and an LLM to detect PII and credentials, defend against direct and indirect prompt injections, enforce role-based access control (RBAC) for RAG retrieval, inspect uploaded files/images, and log security events without storing raw sensitive content.

## Features

- **PII & Secrets Inspection (`app/detectors/`)**: Detects Indian Aadhaar (with Verhoeff checksum + contextual patterns), PAN, Indian mobile numbers, Luhn-validated credit/debit cards, API keys, JWTs, and plaintext passwords/credentials, applying configurable actions (`MASK`, `BLOCK`, `WARN`, `REQUIRE_APPROVAL`, `ALLOW`).
- **Prompt Injection Defense**: Detects direct instruction overrides, jailbreaks, delimiter spoofing, system-prompt exfiltration, and obfuscated Base64 payloads.
- **Active Jailbreak Counter-Deception (`app/honeypot_service.py`)**: Routes detected jailbreak attempts to a honeypot response service instead of simply returning a plain block message.
- **Multi-Modal / File Scanning (`vision_detector.py` & document parsers)**: Supports inspection of uploaded images and documents using `pillow`, `pytesseract`, `pymupdf`, `python-docx`, and `openpyxl`.
- **Access-Controlled RAG (`app/rag_engine.py`)**: Enforces user clearance level and department checks before retrieved context reaches the LLM, and scans retrieved chunks for indirect prompt injection.
- **Configurable Policy Engine (`policies.yaml`, `app/policy_engine.py`)**: Maps detection categories to enforcement actions dynamically via YAML and SQLite.
- **Privacy-Aware Audit Logging (`app/audit_logger.py`)**: Logs SHA-256 content hashes, event types, actions taken, masked snippets, and latency in milliseconds—without storing raw sensitive content.
- **Live Web Dashboard (`static/`)**: Includes protected chat with a live telemetry inspector, one-click scenario demos, audit & metrics charts, policy configuration, and an in-app benchmark runner.

## Project Structure

```text
hackathon/
├── .gitignore
├── README.md
└── aegis-gateway/
    ├── app/
    │   ├── audit_logger.py       # Privacy-aware SHA-256 audit logging
    │   ├── config.py             # Paths and LLM provider config
    │   ├── database.py           # SQLite schema & seed data
    │   ├── gateway.py            # End-to-end inspection pipeline
    │   ├── honeypot_service.py   # Jailbreak counter-deception handler
    │   ├── llm_service.py        # LLM routing (mock fallback / API)
    │   ├── main.py               # FastAPI routes & static UI serving
    │   ├── policy_engine.py      # Policy evaluation & updates
    │   ├── rag_engine.py         # ACL-filtered RAG + indirect injection scan
    │   └── detectors/            # PII, injection & vision detectors
    ├── evaluation/
    │   ├── benchmark.py          # Automated 32-prompt evaluation runner
    │   └── test_prompts.json     # Labeled test dataset
    ├── static/
    │   ├── index.html            # Dashboard UI
    │   └── app.js                # Frontend logic & charts
    ├── policies.yaml             # Default security policy configuration
    └── requirements.txt          # Python dependencies
git clone https://github.com/nishkathequeen/hackathon.git
cd hackathon/aegis-gateway
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
cat <<'EOF' > README.md
# AegisAI — Enterprise AI Security Gateway

**Problem Statement:** CC6-AI03 — Detection and Prevention of Data Leakage through AI Models

AegisAI is a low-latency security gateway built with **FastAPI** that sits between users and an LLM to detect PII and credentials, defend against direct and indirect prompt injections, enforce role-based access control (RBAC) for RAG retrieval, inspect uploaded files/images, and log security events without storing raw sensitive content.

## Features

- **PII & Secrets Inspection (`app/detectors/`)**: Detects Indian Aadhaar (with Verhoeff checksum + contextual patterns), PAN, Indian mobile numbers, Luhn-validated credit/debit cards, API keys, JWTs, and plaintext passwords/credentials, applying configurable actions (`MASK`, `BLOCK`, `WARN`, `REQUIRE_APPROVAL`, `ALLOW`).
- **Prompt Injection Defense**: Detects direct instruction overrides, jailbreaks, delimiter spoofing, system-prompt exfiltration, and obfuscated Base64 payloads.
- **Active Jailbreak Counter-Deception (`app/honeypot_service.py`)**: Routes detected jailbreak attempts to a honeypot response service instead of simply returning a plain block message.
- **Multi-Modal / File Scanning (`vision_detector.py` & document parsers)**: Supports inspection of uploaded images and documents using `pillow`, `pytesseract`, `pymupdf`, `python-docx`, and `openpyxl`.
- **Access-Controlled RAG (`app/rag_engine.py`)**: Enforces user clearance level and department checks before retrieved context reaches the LLM, and scans retrieved chunks for indirect prompt injection.
- **Configurable Policy Engine (`policies.yaml`, `app/policy_engine.py`)**: Maps detection categories to enforcement actions dynamically via YAML and SQLite.
- **Privacy-Aware Audit Logging (`app/audit_logger.py`)**: Logs SHA-256 content hashes, event types, actions taken, masked snippets, and latency in milliseconds—without storing raw sensitive content.
- **Live Web Dashboard (`static/`)**: Includes protected chat with a live telemetry inspector, one-click scenario demos, audit & metrics charts, policy configuration, and an in-app benchmark runner.

## Project Structure

    hackathon/
    ├── .gitignore
    ├── README.md
    └── aegis-gateway/
        ├── app/
        │   ├── audit_logger.py       # Privacy-aware SHA-256 audit logging
        │   ├── config.py             # Paths and LLM provider config
        │   ├── database.py           # SQLite schema & seed data
        │   ├── gateway.py            # End-to-end inspection pipeline
        │   ├── honeypot_service.py   # Jailbreak counter-deception handler
        │   ├── llm_service.py        # LLM routing (mock fallback / API)
        │   ├── main.py               # FastAPI routes & static UI serving
        │   ├── policy_engine.py      # Policy evaluation & updates
        │   ├── rag_engine.py         # ACL-filtered RAG + indirect injection scan
        │   └── detectors/            # PII, injection & vision detectors
        ├── evaluation/
        │   ├── benchmark.py          # Automated 32-prompt evaluation runner
        │   └── test_prompts.json     # Labeled test dataset
        ├── static/
        │   ├── index.html            # Dashboard UI
        │   └── app.js                # Frontend logic & charts
        ├── policies.yaml             # Default security policy configuration
        └── requirements.txt          # Python dependencies

## Tech Stack

- **Backend:** Python 3, FastAPI, Uvicorn, Pydantic, PyYAML, SQLite
- **Document & Vision Support:** Pillow, PyTesseract, PyMuPDF, python-docx, openpyxl, python-multipart, chardet
- **Frontend:** HTML5, Tailwind CSS, Vanilla JavaScript, Chart.js

## Local Setup

Clone the repository and enter the app folder:

    git clone https://github.com/nishkathequeen/hackathon.git
    cd hackathon/aegis-gateway

Create and activate a virtual environment (on Windows use `venv\Scripts\activate`):

    python3 -m venv venv
    source venv/bin/activate

Install dependencies:

    pip install -r requirements.txt

Start the server:

    uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

Open **http://localhost:8000** in your browser (API docs at **http://localhost:8000/docs**).

## Run the Evaluation Benchmark

    python evaluation/benchmark.py

Latest recorded run (`32` labeled prompts):

| Metric | Value |
| :--- | :--- |
| Total Tests | 32 |
| True Positives | 23 |
| True Negatives | 7 |
| False Positives | 1 |
| False Negatives | 1 |
| Precision | 95.83% |
| Recall | 95.83% |
| False Positive Rate | 12.50% |
| Avg Gateway Latency | 0.39 ms |

## Team

- **Nishka Deelwal** (`@nishkathequeen`)
- **Harshita Vij** (`@harshitavij`)
