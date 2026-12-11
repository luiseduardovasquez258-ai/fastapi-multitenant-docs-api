"""Tenant-isolated document upload, versioning, SHA-256 verification, and CSV import."""

import csv
import io

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_current_user, require_roles
from app.models import AuditLog, Document, User
from app.schemas import (
    CsvImportResponse,
    CsvRowError,
    DocumentResponse,
    IntegrityVerifyResponse,
    PaginatedDocumentsResponse,
)
from app.security import compute_sha256

router = APIRouter(prefix="/documents", tags=["Documents"])

REQUIRED_CSV_COLUMNS = {"title", "category", "notes"}


def _next_version(db: Session, company_id: int, title: str) -> int:
    max_version = db.scalar(
        select(func.max(Document.version)).where(
            Document.company_id == company_id,
            Document.title == title,
        )
    )
    return (max_version or 0) + 1


@router.post("", response_model=DocumentResponse, status_code=status.HTTP_201_CREATED)
async def upload_document(
    title: str = Form(..., min_length=2, max_length=200),
    category: str = Form(..., min_length=2, max_length=80),
    notes: str = Form(""),
    file: UploadFile = File(...),
    current_user: User = Depends(require_roles("admin", "editor")),
    db: Session = Depends(get_db),
) -> DocumentResponse:
    """Upload a document, assign an incremental version per title, and store its SHA-256 hash."""
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file cannot be empty.")

    clean_title = title.strip()
    clean_category = category.strip()
    version = _next_version(db, current_user.company_id, clean_title)
    digest = compute_sha256(raw_bytes)

    doc = Document(
        company_id=current_user.company_id,
        title=clean_title,
        category=clean_category,
        notes=notes.strip(),
        version=version,
        sha256_hash=digest,
        size_bytes=len(raw_bytes),
        uploaded_by=current_user.id,
    )
    db.add(doc)
    db.flush()

    db.add(
        AuditLog(
            company_id=current_user.company_id,
            user_id=current_user.id,
            action="DOCUMENT_UPLOADED",
            resource=f"document:{doc.id}",
            detail=f"Uploaded '{doc.title}' v{doc.version} (sha256={doc.sha256_hash[:12]}...)",
        )
    )
    db.commit()
    db.refresh(doc)
    return DocumentResponse.model_validate(doc)


@router.get("", response_model=PaginatedDocumentsResponse)
def list_documents(
    category: str | None = Query(default=None),
    q: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedDocumentsResponse:
    """List documents belonging strictly to the caller's company."""
    filters = [Document.company_id == current_user.company_id]
    if category:
        filters.append(Document.category == category.strip())
    if q:
        filters.append(Document.title.ilike(f"%{q.strip()}%"))

    total = db.scalar(select(func.count(Document.id)).where(*filters)) or 0
    rows = db.scalars(
        select(Document)
        .where(*filters)
        .order_by(Document.created_at.desc(), Document.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return PaginatedDocumentsResponse(
        items=[DocumentResponse.model_validate(item) for item in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post("/{document_id}/verify", response_model=IntegrityVerifyResponse)
async def verify_document_integrity(
    document_id: int,
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> IntegrityVerifyResponse:
    """Verify whether a submitted file matches the stored SHA-256 digest for that tenant document."""
    doc = db.scalar(
        select(Document).where(
            Document.id == document_id,
            Document.company_id == current_user.company_id,
        )
    )
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")

    raw_bytes = await file.read()
    actual_sha256 = compute_sha256(raw_bytes)
    is_valid = actual_sha256 == doc.sha256_hash

    db.add(
        AuditLog(
            company_id=current_user.company_id,
            user_id=current_user.id,
            action="DOCUMENT_VERIFIED",
            resource=f"document:{doc.id}",
            detail=f"Integrity check for '{doc.title}' v{doc.version}: valid={is_valid}",
        )
    )
    db.commit()

    return IntegrityVerifyResponse(
        document_id=doc.id,
        title=doc.title,
        version=doc.version,
        expected_sha256=doc.sha256_hash,
        actual_sha256=actual_sha256,
        valid=is_valid,
    )


@router.post("/import-csv", response_model=CsvImportResponse, status_code=status.HTTP_200_OK)
async def import_documents_csv(
    file: UploadFile = File(...),
    current_user: User = Depends(require_roles("admin", "editor")),
    db: Session = Depends(get_db),
) -> CsvImportResponse:
    """Validate and batch-import document records from a UTF-8 CSV file row by row."""
    raw_bytes = await file.read()
    try:
        decoded_text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="CSV file must be UTF-8 encoded.") from exc

    reader = csv.DictReader(io.StringIO(decoded_text))
    if reader.fieldnames is None or not REQUIRED_CSV_COLUMNS.issubset(set(reader.fieldnames)):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CSV header must include columns: title, category, notes.",
        )

    inserted_docs: list[Document] = []
    errors: list[CsvRowError] = []

    for row_num, row in enumerate(reader, start=2):
        title = (row.get("title") or "").strip()
        category = (row.get("category") or "").strip()
        notes = (row.get("notes") or "").strip()

        if len(title) < 2:
            errors.append(CsvRowError(row_number=row_num, error="Column 'title' must have at least 2 characters."))
            continue
        if len(category) < 2:
            errors.append(CsvRowError(row_number=row_num, error="Column 'category' must have at least 2 characters."))
            continue

        version = _next_version(db, current_user.company_id, title)
        content_bytes = f"{title}|{category}|{notes}".encode("utf-8")
        doc = Document(
            company_id=current_user.company_id,
            title=title,
            category=category,
            notes=notes,
            version=version,
            sha256_hash=compute_sha256(content_bytes),
            size_bytes=len(content_bytes),
            uploaded_by=current_user.id,
        )
        db.add(doc)
        db.flush()
        inserted_docs.append(doc)

    db.add(
        AuditLog(
            company_id=current_user.company_id,
            user_id=current_user.id,
            action="CSV_IMPORTED",
            resource=f"company:{current_user.company_id}",
            detail=f"Imported {len(inserted_docs)} valid rows with {len(errors)} rejected rows",
        )
    )
    db.commit()

    for doc in inserted_docs:
        db.refresh(doc)

    return CsvImportResponse(
        inserted_count=len(inserted_docs),
        error_count=len(errors),
        errors=errors,
        inserted_documents=[DocumentResponse.model_validate(doc) for doc in inserted_docs],
    )
