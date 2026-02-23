# Project Aegis-Agent

Asynchronous security research tool to identify exposed AI agent infrastructure (Ollama, OpenClaw, vLLM/FastAPI, LM Studio) and craft responsible disclosure notices. The tool only performs header/service checks — no exploit or code execution attempts.

## Core Principles
- Strictly identification-only probes (HTTP header grabs, minimal schema checks)
- Custom User-Agent for transparency: `AegisAgent-Research-Bot (contact: <email>; research-id: <id>)`
- Fingerprinting: Ollama `/api/tags`, OpenClaw WebSocket gateway on `18789`, generic agent headers/titles
- Ethical disclosure flow with ARIN/Whois lookup and Markdown email template (remediation included)
- Local SQLite persistence to avoid duplicate notifications

## Layout
- `scanner/`: asyncio + aiohttp engine for concurrent port checks and header grabs
- `fingerprints/`: service detection logic (Ollama, OpenClaw, general agent heuristics)
- `notifier/`: ARIN/Whois contact lookup and responsible disclosure generator
- `data/`: SQLite helpers and schema for findings (IP, Port, Service, Date Found, Notification Status)
- `tests/`: unit tests for scanner, fingerprints, notifier, and DB interactions

## Quick Start
1) Python 3.11+
2) Install deps: `pip install -r requirements.txt`
3) Prepare targets file: newline-separated IPs/hosts (comments with `#` are ignored)
4) Run a scan (default ports: 11434, 18789, 8000, 8080, 1234):

```bash
python main.py --targets targets.txt --concurrency 100 --contact-email you@example.com --research-id 001
```

5) Generate responsible-disclosure drafts for pending findings:

```bash
python main.py --notify --contact-email you@example.com --research-id 001
```

Outputs are stored in `data/aegis_agent.db` (SQLite). Each finding records IP, port, service, timestamp, notification status, and evidence.

## Safety Notes
- Do not send model prompts or commands that could trigger code execution.
- Targets should be owned by you or explicitly approved for research.
- Default remediation guidance: change `OLLAMA_HOST`/`AGENT_BIND` from `0.0.0.0` to `127.0.0.1` and restrict firewall exposure.
