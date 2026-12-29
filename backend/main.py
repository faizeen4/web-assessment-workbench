
from sqlalchemy import create_engine, Column, Integer, String, Text, ForeignKey, DateTime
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



app = FastAPI(
    title="Web Assessment Workbench",
    description="A local platform for managing web security assessments.",
    version="1.0.0"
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
    owasp_category: Optional[str] = None
    endpoint: Optional[str] = None
    description: Optional[str] = None
    reproduction_steps: Optional[str] = None
    remediation: Optional[str] = None


class FindingResponse(BaseModel):
    id: int
    engagement_id: int
    title: str
    severity: str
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
