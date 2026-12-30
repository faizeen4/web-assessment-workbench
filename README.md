

# Web Assessment Workbench

A web-based security assessment platform designed to help penetration testers organize security engagements, document vulnerabilities, manage evidence, and conduct structured web application security assessments.

## Project Overview

The Web Assessment Workbench aims to provide a centralized environment for managing web application security assessments.

The project is being developed as part of a practical cybersecurity engineering exercise, with the goal of building an installable platform that supports a structured penetration testing workflow.

## Day 1 – Initial Development

### Implemented
- Established the initial project structure.
- Set up the Python backend using FastAPI.
- Integrated SQLite for local database storage.
- Configured SQLAlchemy for database interaction.
- Implemented the initial API structure.
- Established the foundation for assessment engagement and vulnerability management.
- Deployed OWASP Juice Shop locally using Docker and explored its functionality.
- Identified and demonstrated a SQL injection vulnerability in the product search functionality.
- Implemented the initial engagement, finding, evidence and retest workflows.

## Day 2 – Workbench Core Development

### Implemented

**Findings Management**
- Developed the findings editor for creating and updating vulnerability records.
- Added finding deletion with cleanup of associated evidence and retest records.

**CVSS Calculator**
- Integrated a CVSS v3.1 calculator.
- Added automatic severity score and vector calculation.
- Verified that calculated scores and severity levels persist correctly.

**Evidence Management**
- Implemented evidence upload and download functionality.
- Added individual evidence deletion.
- Implemented cleanup of newly uploaded evidence when an editing session is cancelled.

**OWASP ZAP Integration**
- Performed an automated scan of the local OWASP Juice Shop application.
- Implemented JSON report importing with a preview stage.
- Added duplicate handling during import.
- Successfully imported 9 scanner findings into the workbench for further review.

*Note: Imported scanner alerts require manual validation before being treated as confirmed vulnerabilities.*

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, FastAPI |
| Frontend | React, Vite |
| Database | SQLite |
| ORM | SQLAlchemy |
| API Documentation | Swagger UI |
| Security Testing | OWASP ZAP, OWASP Juice Shop |
| Development Environment | Kali Linux |
| Version Control | Git, GitHub |

## Project Structure

```text
web-assessment-workbench/
├── backend/
│   └── main.py
├── frontend/
│   ├── src/
│   │   ├── App.jsx
│   │   ├── FindingForm.jsx
│   │   └── CVSSCalculator.jsx
│   ├── package.json
│   └── vite.config.js
├── evidence/
├── requirements.txt
├── .gitignore
└── README.md
```

## Running the Project

### 1. Clone the repository

```bash
git clone https://github.com/faizeen4/web-assessment-workbench.git
cd web-assessment-workbench
```

### 2. Set up the backend

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Start the backend:

```bash
uvicorn backend.main:app --reload
```

Backend API: `http://127.0.0.1:8000`

API documentation: `http://127.0.0.1:8000/docs`

### 3. Set up the frontend

Open another terminal:

```bash
cd frontend
npm install
npm run dev
```

Frontend dashboard: `http://localhost:5173`

## Development Roadmap

- [x] Day 1 – Initial backend and assessment workflow.
- [x] Day 2 – Workbench core, CVSS calculator, evidence management and ZAP integration.
- [ ] Day 3 – Reporting, PDF export, retesting and assessment coverage.
- [ ] Day 4 – Further testing, refinement and improvements.
- [ ] Day 5 – Final validation and client-ready assessment report.

## Disclaimer

This project is intended for educational purposes and authorized cybersecurity assessments. Security testing should only be conducted against applications and systems for which explicit authorization has been obtained.

---

**Author:** Faizeen Dilshad

*Web Assessment Workbench – Cybersecurity Project*

