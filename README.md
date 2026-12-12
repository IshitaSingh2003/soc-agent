# Pip — Prompt-Injection-Resilient SOC Agent

Pip is an AI-powered Security Operations Centre (SOC) alert-triage agent designed to investigate security alerts while resisting prompt-injection attacks.

Built as part of a research project on prompt-injection resilience in tool-using AI agents, Pip implements the **G3 guardrail architecture**: a deterministic Tier-0 security gate, a single model call for alert analysis, and deterministic output validation.

Upload security alerts in JSON, JSONL, CSV, `key=value`, or plain-text log formats. Pip analyses each alert, classifies its severity, identifies potential malicious activity, and provides structured reasoning.

For malicious or escalated alerts, Pip also generates a step-by-step incident response guide covering:

- **Contain:** Immediate actions to limit potential damage.
- **Investigate:** Steps to understand the incident and identify affected systems.
- **Remediate:** Actions to eliminate the threat.
- **Recover:** Steps to restore normal operations and verify system integrity.

Response guides reference MITRE ATT&CK techniques and incident-response playbooks. A citation checker verifies that referenced sources were actually retrieved and flags unsupported steps with a *"no source, verify"* warning.

Results can be exported as Markdown, JSON, or PDF.

---

## Features

- **Prompt-injection resilience:** Implements the G3 multi-layer guardrail architecture.
- **Automated alert triage:** Analyses uploaded security alerts and classifies potential threats.
- **Incident response guidance:** Generates structured response steps for malicious and escalated alerts.
- **MITRE ATT&CK integration:** Connects findings and response recommendations to relevant ATT&CK techniques.
- **Source verification:** Checks retrieved references and flags unsupported recommendations.
- **Multiple input formats:** Supports JSON, JSONL, CSV, `key=value`, and plain-text logs.
- **Exportable results:** Download triage reports in Markdown, JSON, or PDF.
- **Local execution:** Run the complete application on your own computer using your own Groq API key.

## Project Structure

```text
pip-soc-agent/
│
├── backend/
│   ├── Python application
│   ├── G3 guardrail implementation
│   ├── SOC agent and alert triage
│   ├── MITRE ATT&CK knowledge base
│   ├── Incident response guide
│   ├── Citation checker
│   └── tests/
│
├── frontend/
│   └── React + Vite source code
│
├── web/
│   └── Built frontend application
│
├── scripts/
│   └── Project utility scripts
│
├── pyproject.toml
├── requirements.txt
├── requirements-dev.txt
├── .env.example
└── README.md
```

The `backend/` directory contains the agent, guardrails, and supporting logic. The `frontend/` directory contains the React source code, while `web/` contains the built frontend served by the Python application.

## Running Pip Locally

You can download or clone this repository and run Pip on your own computer. No deployment or hosting setup is required.

### 1. Prerequisites

Make sure you have:

- Python 3.10 or later (Python 3.12 is recommended).
- Git (optional, if you prefer cloning).
- A Groq API key.

### 2. Download the project

**Option A: Download ZIP**

1. Open this GitHub repository.
2. Click the green **Code** button.
3. Select **Download ZIP**.
4. Extract the downloaded folder to your computer.

**Option B: Clone using Git**

```bash
git clone <repository-url>
cd pip-soc-agent
```

### 3. Create a virtual environment

From the project root, run:

**Windows:**

```bash
python -m venv .venv
.venv\Scripts\activate
```

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure your Groq API key

Pip uses Groq to access the language model.

1. Create a free API key at [Groq Console](https://console.groq.com/keys).
2. Locate the `.env.example` file in the project root.
3. Create a copy named `.env`.
4. Add your API key:

```env
LLM_API_KEY=gsk_your_api_key_here
```

Keep your API key private. Do not commit your `.env` file or share it publicly.

### 6. Start the application

From the project root, run:

```bash
uvicorn backend.server:app --port 8000
```

Open the following address in your browser:

[http://127.0.0.1:8000](http://127.0.0.1:8000)

You should now be able to interact with Pip through its web interface.

**Note:** The application can also run without an API key in demo mode. In this mode, it uses rule-based processing rather than the language model, so AI-powered analysis will not be available.

---

## Running the Tests

The project includes offline tests for the guardrail and supporting components.

Install the development dependencies:

```bash
pip install -r requirements-dev.txt
```

Run the test suite:

```bash
python -m pytest -q backend/tests
```

The current test suite contains 29 offline tests and does not require a Groq API key.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, FastAPI |
| Frontend | React, Vite |
| Language Model | Groq API — gpt-oss-120b |
| Security Architecture | G3 Guardrail |
| Threat Intelligence | MITRE ATT&CK |
| Incident Response | NIST SP 800-61 Rev. 2-inspired playbooks |
| Testing | Pytest |

## Security and Privacy

A few things to keep in mind when running Pip:

- **API keys:** Your personal API key is read from your local `.env` configuration and should never be committed to the repository.
- **Alert processing:** Uploaded alerts are processed in memory and are not saved by the application.
- **External processing:** Alerts are sent to Groq for model-based analysis. Avoid uploading sensitive logs or information you are not authorised to share.
- **Redaction:** IP addresses, email addresses, and usernames are redacted by default.
- **Local execution:** Running Pip locally means you control the application environment and provide your own API key.

## Research Context and Limitations

Pip was developed as part of a research project investigating prompt-injection vulnerabilities in tool-using SOC agents.

The G3 guardrail was evaluated against author-developed prompt-injection test suites, including held-out attack cases. The research examines attack resistance, benign-alert handling, false positives, and token overhead.

The guardrail's evaluation results are documented in the accompanying thesis and should be interpreted within the scope of the tested datasets and experimental conditions. They do not establish immunity against all possible or adaptive prompt-injection attacks.

Incident response guides are intended as decision-support material, not autonomous instructions for executing security operations. Citation verification confirms that a source was retrieved; it does not independently establish that the source fully supports every recommended action.

For additional attribution and reference information, see [NOTICE.md](NOTICE.md).

---

## A Note to Visitors

Pip explores a practical question:

**How do we make AI agents useful in security operations without allowing untrusted inputs to take control of their behaviour?**

The project approaches this through guardrail design, controlled experimentation, and evaluation against prompt-injection attacks.

Feel free to explore the implementation, run the application locally, and experiment with your own Groq API key.
