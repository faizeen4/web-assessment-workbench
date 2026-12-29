# Web Assessment Workbench

A web-based security assessment platform designed to help penetration testers organize security engagements, document vulnerabilities, and manage web application security assessments.

## Project Overview

The Web Assessment Workbench aims to provide a centralized environment for managing web application security assessments.

The project is being developed as part of a practical cybersecurity engineering exercise, with the goal of building an installable platform that supports a structured penetration testing workflow.

The initial development focuses on establishing the application architecture, backend infrastructure, database integration, and core API functionality.

## Day 1 – Initial Development

Day 1 focuses on setting up the foundational infrastructure of the workbench.

### Implemented

- Established the initial project structure.
- Set up the Python backend using FastAPI.
- Integrated SQLite for local database storage.
- Configured SQLAlchemy for database interaction.
- Implemented the initial API structure.
- Established the foundation for assessment engagement and vulnerability management.

### Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, FastAPI |
| Database | SQLite |
| ORM | SQLAlchemy |
| API Documentation | Swagger UI |
| Development Environment | Kali Linux |
| Version Control | Git, GitHub |

## Initial Architecture

```text
Web Assessment Workbench
          |
       FastAPI
          |
      REST APIs
          |
     SQLAlchemy
          |
       SQLite
          |
   Local Database
```

## Running the Backend

### 1. Clone the repository

```bash
git clone https://github.com/faizeen4/web-assessment-workbench.git
cd web-assessment-workbench
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

Activate it:

```bash
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Start the development server

```bash
uvicorn backend.main:app --reload
```

### 5. Access API documentation

Open the following URL in your browser:

```text
http://127.0.0.1:8000/docs
```

## Development Roadmap

The workbench will be developed incrementally, with subsequent development stages focusing on:

- Assessment engagement management.
- Vulnerability documentation and classification.
- Evidence collection and organization.
- Assessment workflow management.
- Reporting and retesting capabilities.

## Disclaimer

This project is intended for educational purposes and authorized cybersecurity assessments. Security testing should only be conducted against applications and systems for which explicit authorization has been obtained.

---

**Author:** Faizeen Dilshad

*Web Assessment Workbench – Day 1 Development*
