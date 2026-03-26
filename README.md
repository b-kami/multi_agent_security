# Multi-Agent Cybersecurity System (MASS)

A modular, AI-powered cybersecurity analysis platform that combines three specialised agents — **Email Phishing Detection**, **Log Anomaly Analysis**, and **IP Range Vulnerability Scanning** — with a cross-context correlation engine and an interactive terminal UI.

---

## Architecture

```
multi_agent_security/
├── agents/
│   ├── email_agent.py      # Phishing detection (FAISS + LLM)
│   ├── log_agent.py         # Log anomaly detection (rules + LLM)
│   └── ip_agent.py          # IP/CVE scanner (Nmap + NVD + LLM)
├── core/
│   ├── dispatcher.py        # Auto-routes input to the right agent
│   └── recommendation_system.py  # Cross-agent correlation & threat narrative
├── data/
│   ├── vector_store/        # FAISS index for email embeddings
│   └── sample_logs/         # Example auth.log for testing
├── utils/
│   └── llm_client.py        # Reusable Groq API wrapper
├── main.py                  # Interactive CLI (rich)
├── .env.example             # Environment variable template
├── requirements.txt         # Pinned dependencies
└── README.md
```

## Tech Stack

| Component | Technology |
|-----------|-----------|
| LLM | Groq API — LLaMA 3.3-70B |
| Vector Search | FAISS (faiss-cpu) |
| Embeddings | sentence-transformers (all-MiniLM-L6-v2) |
| IP Scanning | python-nmap |
| CVE Lookup | NVD REST API v2.0 |
| DNS / URL Analysis | tldextract + dnspython |
| CLI | rich + colorama |
| Environment | python-dotenv |

---

## Setup

### 1. Prerequisites

- **Python 3.10+**
- **Nmap** installed and on PATH (optional — the IP agent falls back to a simulated scan without it)
  - Download: <https://nmap.org/download.html>

### 2. Create a virtual environment

```bash
cd multi_agent_security
python -m venv venv

# Windows
venv\Scripts\activate

# Linux / macOS
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure API keys

```bash
copy .env.example .env
# Edit .env and add your keys:
#   GROQ_API_KEY=gsk_...
#   NVD_API_KEY=...        (optional, improves NVD rate limits)
```

Get your free Groq API key at <https://console.groq.com/keys>.

---

## Usage

### Interactive CLI

```bash
python main.py
```

You will see a menu:

```
1 — Email Phishing Analysis
2 — Log Anomaly Detection
3 — IP Range Vulnerability Scan
4 — Full Pipeline (all 3 agents + correlation)
0 — Exit
```

### Example: Email Analysis

Choose **1**, then paste a suspicious email. Type `END` on a new line when finished.

```
From: security@paypa1-verify.com
To: victim@example.com
Subject: Urgent: Verify Your Account Now!

Dear valued customer,

We detected unusual activity on your PayPal account. Please click
the link below to verify your identity immediately:

https://paypa1-verify.com/secure/login?token=abc123

If you do not verify within 24 hours, your account will be suspended.

Best regards,
PayPal Security Team
END
```

### Example: Log Analysis

Choose **2**, then select `file` and provide the sample log path:

```
data\sample_logs\sample_auth.log
```

### Example: IP Scan

Choose **3**, then enter a CIDR range:

```
192.168.1.0/24
```

### Full Pipeline

Choose **4** and provide input for each agent. Leave any blank to skip.

---

## Reports

All analysis results are automatically saved as timestamped JSON files in the `reports/` directory:

```
reports/
├── email_20260326_103015.json
├── log_20260326_103120.json
├── ip_20260326_103230.json
└── full_pipeline_20260326_103400.json
```

---

## How It Works

### Agent 1 — Email Verification
1. Extracts headers, sender domain, and URLs
2. Detects suspicious keywords and brand spoofing via RegEx
3. Validates domains (MX records) and URLs (tldextract)
4. Compares against known phishing patterns using FAISS vector similarity
5. Sends enriched data to LLaMA 3.3-70B for Chain-of-Thought semantic verdict

### Agent 2 — Log Analyzer
1. Parses auth.log / syslog entries into structured records
2. Applies rule-based detection: brute-force, privilege escalation, port scans, DNS anomalies
3. Tracks patterns in memory per IP / user
4. Sends suspicious sequences to LLaMA 3.3-70B for tactic identification

### Agent 3 — IP Range Analyzer
1. Validates CIDR input via `ipaddress` module
2. Scans with Nmap for open ports and service versions
3. Queries NVD API for matching CVEs with CVSS scores
4. Sends findings to LLaMA 3.3-70B for risk prioritisation

### Cross-Context Correlation
1. Extracts entities (IPs, domains, URLs, CVEs) from all agent outputs
2. Finds shared indicators across reports
3. Computes correlation confidence score
4. Generates a unified threat narrative via LLM when correlation is found

---

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `GROQ_API_KEY` | Yes | Groq API key for LLaMA 3.3-70B |
| `NVD_API_KEY` | No | NVD API key (higher rate limits) |
| `DEBUG` | No | Set to `1` for verbose logging |

---

## License

MIT
