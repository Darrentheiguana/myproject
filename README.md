# DNS Sinkhole System

Python DNS sinkhole for malware detection and traffic interception in educational institution networks
(USIU-Africa, APT 4900).

## Quick start
    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    cp .env.example .env
    python scripts/verify_env.py
    pytest
