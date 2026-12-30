import json
import hashlib
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode

from sqlalchemy import (
    create_engine, Column, Integer, String, Text,
    ForeignKey, DateTime, Float, inspect, text
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker
from datetime import datetime, timezone

from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel, ConfigDict
from typing import Optional

import os
import uuid
from fastapi import UploadFile, File, Form
from fastapi.responses import FileResponse

from typing import Optional, Literal

from fastapi.middleware.cors import CORSMiddleware

DATABASE_URL = "sqlite:///./assessment_workbench.db"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


class Engagement(Base):
    __tablename__ = "engagements"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    target = Column(String, nullable=False)
    scope = Column(Text)
    status = Column(String, default="In Progress")
    created_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    findings = relationship("Finding", back_populates="engagement")


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    engagement_id = Column(Integer, ForeignKey("engagements.id"), nullable=False)
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False)

    cvss_vector = Column(String, nullable=True)
    cvss_score = Column(Float, nullable=True)
    cvss_severity = Column(String, nullable=True)

    owasp_category = Column(String)
    endpoint = Column(String)
    description = Column(Text)
    reproduction_steps = Column(Text)
    remediation = Column(Text)
    status = Column(String, default="Open")

    engagement = relationship("Engagement", back_populates="findings")
    evidence = relationship("Evidence", back_populates="finding")
    retests = relationship("Retest", back_populates="finding")


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False)
    filename = Column(String, nullable=False)
    file_path = Column(String, nullable=False)
    description = Column(Text)
    created_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    finding = relationship("Finding", back_populates="evidence")


class Retest(Base):
    __tablename__ = "retests"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False)
    result = Column(String, nullable=False)
    notes = Column(Text)
    tested_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    finding = relationship("Finding", back_populates="retests")


Base.metadata.create_all(bind=engine)

# SAFE DATABASE MIGRATION: Add CVSS fields if they don't exist

existing_columns = {
    column["name"]
    for column in inspect(engine).get_columns("findings")
}

with engine.begin() as connection:
    if "cvss_vector" not in existing_columns:
        connection.execute(
            text("ALTER TABLE findings ADD COLUMN cvss_vector VARCHAR")
        )

    if "cvss_score" not in existing_columns:
        connection.execute(
            text("ALTER TABLE findings ADD COLUMN cvss_score FLOAT")
        )

    if "cvss_severity" not in existing_columns:
        connection.execute(
            text("ALTER TABLE findings ADD COLUMN cvss_severity VARCHAR")
        )



app = FastAPI(
    title="Web Assessment Workbench",
    description="A local platform for managing web security assessments.",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# DATABASE DEPENDENCY

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# PYDANTIC SCHEMAS

class EngagementCreate(BaseModel):
    name: str
    target: str
    scope: Optional[str] = None


class EngagementResponse(BaseModel):
    id: int
    name: str
    target: str
    scope: Optional[str]
    status: str

    model_config = ConfigDict(from_attributes=True)


class FindingCreate(BaseModel):
    engagement_id: int
    title: str
    severity: str

    cvss_vector: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None

    owasp_category: Optional[str] = None
    endpoint: Optional[str] = None
    description: Optional[str] = None
    reproduction_steps: Optional[str] = None
    remediation: Optional[str] = None

class FindingUpdate(BaseModel):
    title: Optional[str] = None
    severity: Optional[Literal[
        "Critical", "High", "Medium", "Low", "Informational"
    ]] = None

    cvss_vector: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None

    owasp_category: Optional[str] = None
    endpoint: Optional[str] = None
    description: Optional[str] = None
    reproduction_steps: Optional[str] = None
    remediation: Optional[str] = None
    status: Optional[Literal[
        "Open", "Fixed", "Partially Fixed", "Accepted Risk"
    ]] = None

class FindingResponse(BaseModel):
    id: int
    engagement_id: int
    title: str
    severity: str

    cvss_vector: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None

    owasp_category: Optional[str]
    endpoint: Optional[str]
    description: Optional[str]
    reproduction_steps: Optional[str]
    remediation: Optional[str]
    status: str

    model_config = ConfigDict(from_attributes=True)


class RetestCreate(BaseModel):
    result: Literal["Fixed", "Still Vulnerable", "Partially Fixed"]
    notes: Optional[str] = None


class RetestResponse(BaseModel):
    id: int
    finding_id: int
    result: str
    notes: Optional[str]
    tested_at: datetime

    model_config = ConfigDict(from_attributes=True)



# ROOT ENDPOINT

@app.get("/")
def home():
    return {
        "message": "Web Assessment Workbench API is running"
    }


# ENGAGEMENT ENDPOINTS

@app.post("/engagements", response_model=EngagementResponse, status_code=201)
def create_engagement(data: EngagementCreate, db=Depends(get_db)):
    engagement = Engagement(**data.model_dump())

    db.add(engagement)
    db.commit()
    db.refresh(engagement)

    return engagement


@app.get("/engagements", response_model=list[EngagementResponse])
def get_engagements(db=Depends(get_db)):
    return db.query(Engagement).all()


@app.get("/engagements/{engagement_id}", response_model=EngagementResponse)
def get_engagement(engagement_id: int, db=Depends(get_db)):
    engagement = db.query(Engagement).filter(
        Engagement.id == engagement_id
    ).first()

    if not engagement:
        raise HTTPException(status_code=404, detail="Engagement not found")

    return engagement

# ZAP IMPORT - PREVIEW

def normalize_endpoint(url):
    parsed = urlparse(url)

    ignored_params = {"sid", "t", "timestamp", "token"}

    query = [
        (key, value)
        for key, value in parse_qsl(parsed.query)
        if key.lower() not in ignored_params
    ]

    return urlunparse((
        parsed.scheme,
        parsed.netloc,
        parsed.path.rstrip("/"),
        "",
        urlencode(query),
        ""
    ))
    
@app.post("/imports/zap/preview")
async def preview_zap_import(
    engagement_id: int,
    file: UploadFile = File(...),
    db=Depends(get_db)
):
    # Validate engagement
    engagement = db.query(Engagement).filter(
        Engagement.id == engagement_id
    ).first()

    if not engagement:
        raise HTTPException(
            status_code=404,
            detail="Engagement not found"
        )

    # Validate file extension
    if not (file.filename or "").lower().endswith(".json"):
        raise HTTPException(
            status_code=400,
            detail="Please upload a ZAP JSON report"
        )

    # Read report with a size limit
    content = await file.read(10 * 1024 * 1024 + 1)

    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(
            status_code=413,
            detail="Report exceeds 10 MB"
        )

    try:
        report = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON report"
        )

    if not isinstance(report, dict):
        raise HTTPException(
            status_code=400,
            detail="Unexpected ZAP report format"
        )

    # Parse engagement target
    target = urlparse(engagement.target)

    if not target.hostname:
        raise HTTPException(
            status_code=400,
            detail="Engagement target URL is invalid"
        )

    target_host = target.hostname.lower()
    target_port = target.port or (
        443 if target.scheme == "https" else 80
    )

    # Permit localhost and 127.0.0.1 as equivalent loopback hosts
    loopback_hosts = {"localhost", "127.0.0.1", "::1"}

    allowed_hosts = (
        loopback_hosts
        if target_host in loopback_hosts
        else {target_host}
    )

    candidates = []
    matched_sites = 0

    severity_map = {
        "3": "High",
        "2": "Medium",
        "1": "Low",
        "0": "Informational"
    }

    for site in report.get("site", []):
        host = str(site.get("@host", "")).lower()

        try:
            port = int(site.get("@port", 443 if site.get("@ssl") == "true" else 80))
        except (ValueError, TypeError):
            continue

        if host not in allowed_hosts or port != target_port:
            continue

        matched_sites += 1

        for alert in site.get("alerts", []):
            name = alert.get("name") or alert.get("alert") or "Unnamed ZAP alert"
            risk_code = str(alert.get("riskcode", "0"))
            risk = alert.get("riskdesc", "Unknown")

            instances = alert.get("instances", [])

            normalized_instances = []

            for instance in instances:
                normalized_instances.append({
                    "url": instance.get("uri", ""),
                    "method": instance.get("method", ""),
                    "parameter": instance.get("param", ""),
                    "evidence": instance.get("evidence", ""),
                    "attack": instance.get("attack", ""),
                    "other_info": instance.get("otherinfo", "")
                })

                        # Stable identity based on endpoint structure
            identity_instances = []

            for item in normalized_instances:
                parsed_url = urlparse(item["url"])

                identity_instances.append({
                    "path": parsed_url.path.rstrip("/"),
                    "method": item["method"].upper(),
                    "parameter": item["parameter"].lower()
                })

            identity = {
                "plugin_id": alert.get("pluginid"),
                "name": name.strip().lower(),
                "instances": sorted(
                    identity_instances,
                    key=lambda x: (
                        x["path"], x["method"], x["parameter"]
                    )
                )
            }

            candidate_id = hashlib.sha256(
                json.dumps(identity, sort_keys=True).encode("utf-8")
            ).hexdigest()[:16]

            endpoint = (
                normalized_instances[0]["url"]
                if normalized_instances else ""
            )

            normalized_endpoint = normalize_endpoint(endpoint)

            existing_findings = db.query(Finding).filter(
                Finding.engagement_id == engagement_id
            ).all()

            duplicate = any(
                finding.title.strip().lower() == name.strip().lower()
                and normalize_endpoint(finding.endpoint or "") == normalized_endpoint
                for finding in existing_findings
            )
               


            # Scanner output is not automatically a confirmed vulnerability
            is_generic_alert = name.strip().lower() == "modern web application"
            is_informational = risk_code == "0"

            candidates.append({
                "candidate_id": candidate_id,
                "title": name,
                "scanner_risk": risk,
                "severity": severity_map.get(risk_code, "Informational"),
                "confidence": alert.get("confidence", ""),
                "endpoint": endpoint,
                "description": alert.get("desc", ""),
                "remediation": alert.get("solution", ""),
                "cwe_id": alert.get("cweid", ""),
                "wasc_id": alert.get("wascid", ""),
                "plugin_id": alert.get("pluginid", ""),
                "reference": alert.get("reference", ""),
                "instances": normalized_instances,
                "instance_count": len(normalized_instances),
                "duplicate": duplicate,
                "default_selected": not is_informational and not is_generic_alert and not duplicate,
                "review_required": True
            })

    return {
        "engagement_id": engagement_id,
        "engagement_target": engagement.target,
        "report_generated": report.get("@generated", ""),
        "matched_sites": matched_sites,
        "candidate_count": len(candidates),
        "candidates": candidates
    }


@app.post("/imports/zap/confirm")
async def confirm_zap_import(
    engagement_id: int = Form(...),
    candidate_ids: str = Form(...),
    file: UploadFile = File(...),
    db=Depends(get_db)
):
    engagement = db.query(Engagement).filter(
        Engagement.id == engagement_id
    ).first()

    if not engagement:
        raise HTTPException(status_code=404, detail="Engagement not found")

    if not (file.filename or "").lower().endswith(".json"):
        raise HTTPException(status_code=400, detail="Upload a ZAP JSON report")

    content = await file.read(10 * 1024 * 1024 + 1)

    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Report exceeds 10 MB")

    try:
        report = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Invalid JSON report")

    selected_ids = {
        item.strip() for item in candidate_ids.split(",") if item.strip()
    }

    if not selected_ids:
        raise HTTPException(status_code=400, detail="Select at least one finding")

    target = urlparse(engagement.target)
    target_host = (target.hostname or "").lower()
    target_port = target.port or (443 if target.scheme == "https" else 80)

    loopback_hosts = {"localhost", "127.0.0.1", "::1"}
    allowed_hosts = (
        loopback_hosts if target_host in loopback_hosts else {target_host}
    )

    severity_map = {
        "3": "High",
        "2": "Medium",
        "1": "Low",
        "0": "Informational"
    }

    imported = []
    skipped = []

    for site in report.get("site", []):
        host = str(site.get("@host", "")).lower()

        try:
            port = int(site.get("@port", 443 if site.get("@ssl") == "true" else 80))
        except (ValueError, TypeError):
            continue

        if host not in allowed_hosts or port != target_port:
            continue

        for alert in site.get("alerts", []):
            name = alert.get("name") or alert.get("alert") or "Unnamed ZAP alert"
            risk_code = str(alert.get("riskcode", "0"))

            instances = alert.get("instances", [])
            normalized_instances = [
                {
                    "url": item.get("uri", ""),
                    "method": item.get("method", ""),
                    "parameter": item.get("param", "")
                }
                for item in instances
            ]

            identity_instances = []
            for item in normalized_instances:
                parsed_url = urlparse(item["url"])
                identity_instances.append({
                    "path": parsed_url.path.rstrip("/"),
                    "method": item["method"].upper(),
                    "parameter": item["parameter"].lower()
                })

            identity = {
                "plugin_id": alert.get("pluginid"),
                "name": name.strip().lower(),
                "instances": sorted(
                    identity_instances,
                    key=lambda x: (x["path"], x["method"], x["parameter"])
                )
            }

            candidate_id = hashlib.sha256(
                json.dumps(identity, sort_keys=True).encode("utf-8")
            ).hexdigest()[:16]

            if candidate_id not in selected_ids:
                continue

            if risk_code == "0" or name.strip().lower() == "modern web application":
                skipped.append({"title": name, "reason": "Informational alert"})
                continue

            endpoint = (
                normalized_instances[0]["url"]
                if normalized_instances else ""
            )

            normalized_endpoint = normalize_endpoint(endpoint)

            existing_findings = db.query(Finding).filter(
                Finding.engagement_id == engagement_id
            ).all()

            existing = any(
                finding.title.strip().lower() == name.strip().lower()
                and normalize_endpoint(finding.endpoint or "") == normalized_endpoint
                for finding in existing_findings
            )

            if existing:
                skipped.append({
                    "title": name,
                    "reason": "Duplicate"
                })
                continue

            finding = Finding(
                engagement_id=engagement_id,
                title=name,
                severity=severity_map.get(risk_code, "Informational"),
                endpoint=endpoint,
                description=alert.get("desc", ""),
                remediation=alert.get("solution", ""),
                status="Open"
            )

            db.add(finding)
            db.flush()

            imported.append({
                "finding_id": finding.id,
                "title": name
            })


    db.commit()

    return {
        "imported_count": len(imported),
        "imported": imported,
        "skipped": skipped
    }


# FINDING ENDPOINTS

@app.post("/findings", response_model=FindingResponse, status_code=201)
def create_finding(data: FindingCreate, db=Depends(get_db)):

    engagement = db.query(Engagement).filter(
        Engagement.id == data.engagement_id
    ).first()

    if not engagement:
        raise HTTPException(status_code=404, detail="Engagement not found")

    finding = Finding(**data.model_dump())

    db.add(finding)
    db.commit()
    db.refresh(finding)

    return finding


@app.get("/findings", response_model=list[FindingResponse])
def get_findings(
    engagement_id: Optional[int] = None,
    db=Depends(get_db)
):
    query = db.query(Finding)

    if engagement_id is not None:
        query = query.filter(Finding.engagement_id == engagement_id)

    return query.all()


@app.get("/findings/{finding_id}", response_model=FindingResponse)
def get_finding(finding_id: int, db=Depends(get_db)):
    finding = db.query(Finding).filter(
        Finding.id == finding_id
    ).first()

    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    return finding

@app.put("/findings/{finding_id}", response_model=FindingResponse)
def update_finding(
    finding_id: int,
    data: FindingUpdate,
    db=Depends(get_db)
):
    finding = db.query(Finding).filter(
        Finding.id == finding_id
    ).first()

    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    updates = data.model_dump(exclude_unset=True)

    for key, value in updates.items():
        setattr(finding, key, value)

    db.commit()
    db.refresh(finding)

    return finding


@app.delete("/findings/{finding_id}", status_code=204)
def delete_finding(finding_id: int, db=Depends(get_db)):
    finding = db.query(Finding).filter(
        Finding.id == finding_id
    ).first()

    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    # Collect associated evidence file paths
    evidence_items = db.query(Evidence).filter(
        Evidence.finding_id == finding_id
    ).all()

    evidence_paths = [item.file_path for item in evidence_items]

    # Delete associated database records
    db.query(Evidence).filter(
        Evidence.finding_id == finding_id
    ).delete(synchronize_session=False)

    db.query(Retest).filter(
        Retest.finding_id == finding_id
    ).delete(synchronize_session=False)

    db.delete(finding)
    db.commit()

    # Remove evidence files from disk
    for file_path in evidence_paths:
        try:
            if os.path.isfile(file_path):
                os.remove(file_path)
        except OSError:
            pass

    return None



EVIDENCE_DIR = "evidence"

os.makedirs(EVIDENCE_DIR, exist_ok=True)

ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".pdf", ".txt"}


@app.post("/findings/{finding_id}/evidence", status_code=201)
def upload_evidence(
    finding_id: int,
    file: UploadFile = File(...),
    description: str = Form(""),
    db=Depends(get_db)
):
    finding = db.query(Finding).filter(
        Finding.id == finding_id
    ).first()

    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    extension = os.path.splitext(file.filename or "")[1].lower()

    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(status_code=400, detail="File type not allowed")

    safe_filename = f"{uuid.uuid4().hex}{extension}"
    finding_folder = os.path.join(EVIDENCE_DIR, str(finding_id))
    os.makedirs(finding_folder, exist_ok=True)

    file_path = os.path.join(finding_folder, safe_filename)

    content = file.file.read(5 * 1024 * 1024 + 1)

    if len(content) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File too large (5 MB maximum)")

    with open(file_path, "wb") as output:
        output.write(content)

    evidence = Evidence(
        finding_id=finding_id,
        filename=file.filename,
        file_path=file_path,
        description=description
    )

    db.add(evidence)
    db.commit()
    db.refresh(evidence)

    return {
        "message": "Evidence uploaded successfully",
        "evidence_id": evidence.id,
        "filename": evidence.filename,
        "finding_id": finding_id
    }


@app.get("/findings/{finding_id}/evidence")
def get_evidence(finding_id: int, db=Depends(get_db)):
    return db.query(Evidence).filter(
        Evidence.finding_id == finding_id
    ).all()


@app.get("/evidence/{evidence_id}/download")
def download_evidence(evidence_id: int, db=Depends(get_db)):
    evidence = db.query(Evidence).filter(
        Evidence.id == evidence_id
    ).first()

    if not evidence or not os.path.isfile(evidence.file_path):
        raise HTTPException(status_code=404, detail="Evidence not found")

    return FileResponse(
        evidence.file_path,
        filename=evidence.filename
    )

@app.delete("/evidence/{evidence_id}", status_code=204)
def delete_evidence(evidence_id: int, db=Depends(get_db)):
    evidence = db.query(Evidence).filter(
        Evidence.id == evidence_id
    ).first()

    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

    if os.path.isfile(evidence.file_path):
        os.remove(evidence.file_path)

    db.delete(evidence)
    db.commit()

    return None

@app.post(
    "/findings/{finding_id}/retests",
    response_model=RetestResponse,
    status_code=201
)
def create_retest(
    finding_id: int,
    data: RetestCreate,
    db=Depends(get_db)
):
    finding = db.query(Finding).filter(
        Finding.id == finding_id
    ).first()

    if not finding:
        raise HTTPException(
            status_code=404,
            detail="Finding not found"
        )

    retest = Retest(
        finding_id=finding_id,
        result=data.result,
        notes=data.notes
    )

    if data.result == "Fixed":
        finding.status = "Fixed"
    elif data.result == "Partially Fixed":
        finding.status = "Partially Fixed"
    else:
        finding.status = "Open"

    db.add(retest)
    db.commit()
    db.refresh(retest)

    return retest


@app.get(
    "/findings/{finding_id}/retests",
    response_model=list[RetestResponse]
)
def get_retests(finding_id: int, db=Depends(get_db)):
    finding = db.query(Finding).filter(
        Finding.id == finding_id
    ).first()

    if not finding:
        raise HTTPException(
            status_code=404,
            detail="Finding not found"
        )

    return db.query(Retest).filter(
        Retest.finding_id == finding_id
    ).all()
