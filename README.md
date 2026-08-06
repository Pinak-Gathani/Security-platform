# SecureScan AI - Enterprise Security & Vulnerability Platform

SecureScan AI is an enterprise-grade Vulnerability Assessment, Security Reporting, and Risk Management Platform similar in architecture to Nessus, OpenVAS, and Qualys.

---

## 🌟 Architecture & Features

1. **Executive Dashboard**: Live risk trend metrics, threat score distribution charts, active scan pipeline monitoring.
2. **Multi-Target Launcher**: Supports Website URLs, IP Addresses/Servers, Subnet Ranges, Repositories, Container Images, and Cloud Workloads.
3. **Static Application Security Testing (SAST)**: ZIP code project upload and SAST dependency CVE audit.
4. **AI Vulnerability Assistant**: Plain-language risk explainer, remediation advice, and patch prioritization powered by LLM models.
5. **Asset Inventory**: Centralized digital footprint asset manager with department tagging and last-scan timestamps.
6. **CVE & NVD Knowledgebase**: Integrated threat catalog displaying CVSS v3.1 scores, CISA Known Exploited Vulnerabilities, and exploit metrics.
7. **Report Generator**: Exportable HTML, JSON, and printable compliance audit reports with CVSS & MITRE ATT&CK mappings.

---

## 🚀 Quickstart Guide

### Prerequisites
- Python 3.10+
- Pip package manager
- Docker & Docker Compose (Optional for containerized deployment)

### Local Setup Instructions

1. Navigate to the project root directory:
   ```bash
   cd "C:\Users\PINAK GATHANI\.gemini\antigravity\scratch\securescan-ai"
   ```

2. Install python dependencies:
   ```bash
   pip install -r backend/requirements.txt
   ```

3. Launch the FastAPI server:
   ```bash
   python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
   ```

4. Access the web interface in your browser:
   `http://localhost:8000`

5. Interactive OpenAPI Swagger documentation:
   `http://localhost:8000/docs`

---

## 🐳 Docker Deployment

To launch the full containerized environment:

```bash
docker-compose up --build -d
```

---

## 🔑 Default Credentials

- **Username**: `admin`
- **Password**: `admin123`
- **Role**: `Chief Information Security Officer (Admin)`

---

## 📁 Repository Directory Structure

```
securescan-ai/
├── backend/
│   ├── main.py                # FastAPI Entry point & routes
│   ├── config.py              # Application settings & JWT key config
│   ├── models.py              # Pydantic schemas & data models
│   ├── requirements.txt       # Python dependencies
│   └── routers/
│       ├── auth.py            # JWT Authentication & RBAC
│       ├── assets.py          # Asset Management API
│       ├── scans.py           # Scan Engine & Orchestration
│       ├── ai_analysis.py     # AI Risk Synthesizer API
│       ├── vulnerabilities.py # CVE & NVD Search API
│       └── reports.py         # PDF/HTML/JSON Report Exporter
├── frontend/
│   ├── index.html             # Single-Page App HTML Interface
│   ├── styles.css             # Glassmorphic Dark Cybersecurity Theme
│   └── app.js                 # Frontend SPA Logic & Chart.js Integration
├── Dockerfile                 # Container Build definition
├── docker-compose.yml         # Container Orchestration file
└── README.md                  # System Documentation
```
