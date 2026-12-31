# Web Assessment Workbench

A web-based security assessment workbench designed to help penetration testers manage engagements, document vulnerabilities, import automated scan results, track remediation, and generate professional security assessment reports.

The project is being developed as part of a five-day cybersecurity screening project.

## Project Overview

The workbench is used to conduct a security assessment of a locally hosted [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) application.

It provides a centralised interface for managing security findings, recording evidence, calculating CVSS scores, importing OWASP ZAP results, and tracking vulnerability retests.

## Features

### 1. Engagement Management
- Create and manage security assessment engagements.
- Record target application and assessment scope.
- Associate findings with individual engagements.

### 2. Vulnerability Management
- Create, view, and update security findings.
- Record severity, description, affected endpoint, reproduction steps, and remediation.
- Categorise findings using OWASP Top 10 2021.
- Track finding status: Open, Fixed, Partially Fixed, and Accepted Risk.

### 3. CVSS Calculator
- Calculate CVSS scores using CVSS vectors.
- Automatically determine severity levels.
- Associate calculated scores and vectors with findings.

### 4. Evidence Management
- Upload supporting evidence for individual findings.
- Associate evidence files with their respective vulnerabilities.
- Maintain evidence descriptions and file references.

### 5. OWASP ZAP Integration
- Import scan results from OWASP ZAP JSON reports.
- Preview imported findings before confirmation.
- Reduce duplicate findings during import.

### 6. Retesting Workflow
- Record vulnerability retest results:
  - Fixed
  - Still Vulnerable
  - Partially Fixed
- Maintain retest history and notes.
- Automatically update finding status based on retest results.

### 7. PDF Report Generation
- Generate downloadable PDF security assessment reports.
- Include engagement details and executive summaries.
- Display severity distribution and OWASP Top 10 mappings.
- Include detailed vulnerability descriptions, reproduction steps, remediation, supporting evidence, and retest history.

## Technology Stack

| Component | Technologies |
|---|---|
| Backend | Python, FastAPI |
| Frontend | React, Vite |
| Database | SQLite |
| ORM | SQLAlchemy |
| Security Scanner | OWASP ZAP |
| PDF Generation | ReportLab |
| API Testing | curl |
| Version Control | Git, GitHub |

## Project Structure

```text
web-assessment-workbench/
├── backend/
│   └── main.py
├── frontend/
│   ├── src/
│   │   ├── App.jsx
│   │   └── RetestPanel.jsx
│   └── package.json
├── docs/
├── evidence/
├── screenshots/
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation and Setup

### Prerequisites

- Python 3.10+
- Node.js and npm
- Git
- Docker (for running OWASP Juice Shop)

### 1. Clone the repository

```bash
git clone https://github.com/faizeen4/web-assessment-workbench.git
cd web-assessment-workbench
```

### 2. Set up the Python environment

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 3. Start the backend

From the project root:

```bash
uvicorn backend.main:app --reload
```

Backend API:

`http://127.0.0.1:8000`

### 4. Start the frontend

Open another terminal:

```bash
cd frontend
npm install
npm run dev
```

Open the frontend at the local URL displayed by Vite.

### 5. Run OWASP Juice Shop

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
```

Juice Shop:

`http://localhost:3000`

## Assessment Workflow

1. Create a security assessment engagement.
2. Configure the target and assessment scope.
3. Conduct security testing against the target application.
4. Record vulnerabilities manually or import OWASP ZAP results.
5. Assign severity and CVSS scores.
6. Upload supporting evidence.
7. Record reproduction steps and remediation recommendations.
8. Retest vulnerabilities and update their status.
9. Generate a PDF security assessment report.

## Development Progress

| Phase | Focus | Status |
|---|---|---|
| Phase 1: Foundation | Project design, backend setup, and initial Juice Shop testing | Completed |
| Phase 2: Core Workbench | Findings management, CVSS calculator, evidence uploads, and OWASP ZAP integration | Completed |
| Phase 3: Reporting and Retesting | PDF report generation, vulnerability retesting, and manual validation | Completed |
| Phase 4: Security and Packaging | Docker Compose, authentication, upload validation, evidence hashing, and automated tests | In Progress |
| Phase 5: Finalisation | Final assessment, documentation, review, and submission | Planned |

## Current Assessment

The workbench has been used to assess a local OWASP Juice Shop instance.

The assessment includes:
- Manual SQL injection validation.
- External redirect validation.
- OWASP ZAP scan result imports.
- Vulnerability documentation and evidence collection.
- Retesting and PDF report generation.

OWASP Top 10 categorisation is based on recorded findings. Categories without recorded findings should not be interpreted as confirmed secure.

## Future Improvements

- Docker Compose deployment for the workbench and Juice Shop.
- User authentication and login.
- Improved file upload validation.
- Evidence integrity verification using cryptographic hashing.
- Automated tests for CVSS calculations, ZAP imports, and PDF report generation.

## Disclaimer

This project is intended for authorised security assessments and educational purposes. Testing should only be conducted against applications for which permission has been granted.

