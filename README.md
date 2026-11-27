<div align="center">

# 🛡️ STRATA — AI-Powered Insider Threat Detector

**UEBA Security Analytics & SIEM Command Operations Center with Hybrid Gemini AI Incident Briefings**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.0%2B-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Pandas](https://img.shields.io/badge/Pandas-2.0%2B-150458?style=for-the-badge&logo=pandas&logoColor=white)](https://pandas.pydata.org/)
[![Gemini AI](https://img.shields.io/badge/Google%20Gemini-2.5%20Flash-4285F4?style=for-the-badge&logo=google&logoColor=white)](https://ai.google.dev/)
[![License](https://img.shields.io/badge/License-Proprietary-red?style=for-the-badge)](LICENSE)

<br />

![STRATA Landing Hero](assets/screenshots/01_landing_hero.png)

</div>

---

## Overview

**STRATA** is a full-stack User and Entity Behavior Analytics (UEBA) and Security Information and Event Management (SIEM) platform designed to detect insider threats in corporate access logs. It combines vectorized geodesic and statistical heuristics with a hybrid AI incident briefing engine to surface high-risk anomalies—such as impossible travel and off-hours data exfiltration—in real time.

### Key Features

- **Geodesic Impossible Travel Detection**: Vectorized Haversine distance and velocity calculation (`analytics.py`) flags sequential logins exceeding `800.0 km/h` across distances `> 50.0 km` within `180 minutes` from distinct IP addresses.
- **Statistical Payload Exfiltration**: Computes per-event `Bytes_Transferred` Z-Scores (with zero-variance protection) to flag anomalous egress spikes exceeding the configurable threshold (default `Z > 2.0`).
- **Off-Hours Temporal Monitoring**: Flags activity occurring outside the standard enterprise workday (`06:00 – 22:00`).
- **4-Tier Severity Grading**: Automatically classifies every event into `CRITICAL`, `HIGH`, `MEDIUM`, or `BENIGN` based on multi-vector correlation.
- **Hybrid AI Incident Briefing Engine**: Delivers instant (`< 1 ms`) deterministic SOC executive summaries offline, with on-demand **Google Gemini 2.5 Flash** enrichment (`5.0s` timeout + in-memory `AI_CACHE`).
- **Interactive SIEM Command Console (`/soc`)**: Features live sensitivity threshold sliders, geolocation radar arcs, a filterable telemetry forensics table, payload inspector, and one-click CSV threat export.

---

## Tech Stack

- **Backend**: Python 3.10+, Flask 3.0+
- **Analytics & Data**: Pandas 2.0+, NumPy 1.24+
- **AI / LLM**: Google GenAI SDK (`google-genai >= 2.0.0`, `gemini-2.5-flash`)
- **Configuration**: `python-dotenv`
- **Frontend**: HTML5, CSS3, Vanilla JavaScript (served via Flask Jinja2 templates)

---

## Visual Showcase

| Product Architecture & Presets | SIEM KPI Overview & Geolocation Radar |
| :---: | :---: |
| ![Three Pillars](assets/screenshots/02_landing_three_pillars.jpg) | ![KPI Overview](assets/screenshots/05_soc_kpi_overview.jpg) |
| ![Anomaly Presets](assets/screenshots/03_landing_anomaly_presets.png) | ![Geolocation Radar Map](assets/screenshots/06_soc_geolocation_radar_map.jpg) |

| Telemetry Forensics & Payload Inspector | AI Incident Briefing Drawer |
| :---: | :---: |
| ![Telemetry Forensics](assets/screenshots/07_soc_telemetry_forensics_table.jpg) | ![AI Briefing Drawer](assets/screenshots/09_soc_ai_briefing_drawer.jpg) |
| ![Payload Inspector](assets/screenshots/08_soc_forensic_payload_inspector.jpg) | ![SOC Ready Ingestion](assets/screenshots/04_soc_ready_ingestion.png) |

---

## Prerequisites

- **Python**: 3.10 or higher
- **pip**: Python package manager
- **Google Gemini API Key** *(optional)*: Required only for live LLM-enriched briefings; STRATA operates fully offline using its deterministic SOC fallback engine.

---

## Getting Started

### 1. Clone the Repository

```bash
git clone <your-repository-url>
cd <repo-folder>
```

### 2. Create & Activate a Virtual Environment

```bash
# Windows (PowerShell)
python -m venv venv
.\venv\Scripts\Activate.ps1

# macOS / Linux
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Environment Setup

Copy `.env.example` to `.env` and configure your environment variables:

```bash
cp .env.example .env
```

```env
GEMINI_API_KEY=your_gemini_api_key_here
PORT=5000
DEBUG=True
```

### 5. Start the Development Server

```bash
python app.py
```

Open your browser to:
- **Product Landing Page**: [http://127.0.0.1:5000/](http://127.0.0.1:5000/)
- **SIEM Command Console**: [http://127.0.0.1:5000/soc](http://127.0.0.1:5000/soc)

---

## Architecture Overview

### Directory Structure

```text
├── app.py                  # Flask server, REST API routes, and in-memory GLOBAL_CACHE
├── analytics.py            # Schema validation, Haversine travel, Z-score, & 4-tier severity
├── ai_service.py           # Hybrid SOC briefing engine (deterministic fallback + Gemini 2.5 Flash)
├── data_generator.py       # Synthetic enterprise log generator (350+ baseline + injected threats)
├── test_suite.py           # 8-part Flask test client integration suite
├── dummy_sus_log.csv       # Sample CSV fixture for upload & anomaly testing
├── requirements.txt        # Python dependencies
├── .env.example            # Environment variable template
├── assets/
│   └── screenshots/        # UI & console showcase screenshots
├── data/
│   └── uploads/            # Runtime upload directory (git-ignored)
├── static/
│   ├── css/style.css       # SIEM console & landing page styling
│   └── js/app.js           # Frontend state, charts, radar map, & API bindings
└── templates/
    ├── landing.html        # Product overview & architecture landing page
    └── index.html          # SIEM Command Operations Center (/soc)
```

### Data & Detection Flow

```mermaid
flowchart LR
    A[CSV Upload or Synthetic Generator] --> B[validate_log_schema]
    B --> C[detect_threats]
    C -->|Haversine Velocity| D[Impossible Travel]
    C -->|Z-Score + Zero-Var Guard| E[High Volume Egress]
    C -->|06:00-22:00 Window| F[Off-Hours Activity]
    D & E & F --> G[4-Tier Severity Grader]
    G --> H[Flask REST API + GLOBAL_CACHE]
    H --> I[SIEM Console UI]
    H --> J[generate_ai_summary]
    J -->|enrich=false / offline| K[Deterministic SOC Brief]
    J -->|enrich=true + API Key| L[Gemini 2.5 Flash + AI_CACHE]
```

### Mandatory CSV Schema

Uploaded CSV files must contain the following columns (`Action_Type` is optional and defaults to `DATA_ACCESS`):

| Column | Type | Example |
| :--- | :--- | :--- |
| `Timestamp` | ISO / Datetime string | `2026-10-20 03:14:00` |
| `User_ID` | String | `USR_105` |
| `IP_Address` | IPv4 String | `185.220.101.5` |
| `Latitude` | Float | `51.5074` |
| `Longitude` | Float | `-0.1278` |
| `Bytes_Transferred` | Integer | `850000000` |

---

## Environment Variables

| Variable | Description | Default | Required |
| :--- | :--- | :--- | :--- |
| `GEMINI_API_KEY` | Google Gemini API key for live AI incident briefings | — | No (falls back to deterministic engine) |
| `PORT` | Port the Flask server listens on | `5000` | No |
| `DEBUG` | Enable Flask debug mode (`True` / `1`) | `True` | No |

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the STRATA product landing page |
| `GET` | `/soc`, `/workspace` | Serves the SIEM Command Operations Center |
| `GET` | `/api/health` | Health check (`{"status": "healthy", ...}`) |
| `POST` | `/api/generate-sample` | Generates synthetic enterprise logs (350+ events) and runs threat detection |
| `POST` | `/api/analyze` | Accepts `multipart/form-data` CSV `file`, validates schema, and returns threat payload |
| `POST` | `/api/analyze-custom` | Re-evaluates cached logs with custom `zscore_threshold` and `speed_threshold_kmh` |
| `POST` | `/api/ai-summary` | Returns instant heuristic briefing or Gemini-enriched briefing (`{"enrich": true}`) |
| `GET` | `/api/export` | Exports flagged threats as a downloadable `threat_report.csv` |

---

## Testing

Run the 8-part integration test suite using Flask's built-in test client:

```bash
python test_suite.py
```

The suite verifies `/`, `/soc`, `/api/health`, `/api/generate-sample`, `/api/analyze` (using `dummy_sus_log.csv`), `/api/analyze-custom`, `/api/ai-summary` (both instant and enriched modes), and `/api/export`.

---

## Deployment

For production deployments, run behind a WSGI server such as **Gunicorn** (Linux/macOS) or **Waitress** (Windows) with `DEBUG=False`:

```bash
pip install gunicorn
gunicorn -w 4 -b 0.0.0.0:5000 app:app
```

> **Note**: `GLOBAL_CACHE` and `AI_CACHE` are stored in-memory per process. For multi-worker production deployments, externalize state to Redis or a shared database.

---

## Troubleshooting

| Issue | Cause | Resolution |
| :--- | :--- | :--- |
| `Schema Validation Error: Missing mandatory column(s)` | Uploaded CSV lacks required headers | Ensure CSV includes `Timestamp`, `User_ID`, `IP_Address`, `Latitude`, `Longitude`, and `Bytes_Transferred`. |
| AI Briefing shows deterministic fallback instead of Gemini | Missing `GEMINI_API_KEY` or `5.0s` timeout reached | Set `GEMINI_API_KEY` in `.env` and verify outbound network access. |
| Port `5000` already in use | Another process is bound to port 5000 | Set `PORT=5001` in `.env` and restart `python app.py`. |

---

## License

This project is licensed under a **Proprietary License — All Rights Reserved**. See [LICENSE](LICENSE) for full terms. Viewing and cloning for personal or portfolio evaluation is permitted; commercial use and redistribution are prohibited without written permission.
