"""Tenant-isolated audit trail query endpoint (admin only)."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import require_roles
from app.models import AuditLog, User
from app.schemas import AuditLogResponse, PaginatedAuditResponse

router = APIRouter(prefix="/audit", tags=["Audit"])


@router.get("", response_model=PaginatedAuditResponse)
def list_audit_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> PaginatedAuditResponse:
    """List append-only audit logs strictly scoped to the caller's company."""
    tenant_filter = AuditLog.company_id == current_user.company_id
    total = db.scalar(select(func.count(AuditLog.id)).where(tenant_filter)) or 0
    rows = db.scalars(
        select(AuditLog)
        .where(tenant_filter)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return PaginatedAuditResponse(
        items=[AuditLogResponse.model_validate(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
    )
