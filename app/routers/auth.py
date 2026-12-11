"""Tenant registration, user management, and JWT authentication endpoints."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_current_user, require_roles
from app.models import AuditLog, Company, User
from app.schemas import (
    CompanyRegisterRequest,
    LoginRequest,
    TokenResponse,
    UserCreateRequest,
    UserResponse,
)
from app.security import create_access_token, hash_password, verify_password

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register-company", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register_company(payload: CompanyRegisterRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Create a new tenant company alongside its initial admin user."""
    existing_company = db.scalar(
        select(Company).where((Company.name == payload.company_name) | (Company.tax_id == payload.tax_id))
    )
    if existing_company is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Company or tax ID already registered.")

    existing_user = db.scalar(select(User).where(User.email == payload.admin_email.lower()))
    if existing_user is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered.")

    company = Company(name=payload.company_name.strip(), tax_id=payload.tax_id.strip())
    db.add(company)
    db.flush()

    admin = User(
        company_id=company.id,
        email=payload.admin_email.strip().lower(),
        full_name=payload.admin_full_name.strip(),
        role="admin",
        password_hash=hash_password(payload.admin_password),
    )
    db.add(admin)
    db.flush()

    db.add(
        AuditLog(
            company_id=company.id,
            user_id=admin.id,
            action="COMPANY_REGISTERED",
            resource=f"company:{company.id}",
            detail=f"Company '{company.name}' initialized by {admin.email}",
        )
    )
    db.commit()
    db.refresh(admin)

    token = create_access_token(user_id=admin.id, company_id=company.id, role=admin.role)
    return TokenResponse(access_token=token, user=UserResponse.model_validate(admin))


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Authenticate an existing user and issue a bearer JWT."""
    user = db.scalar(select(User).where(User.email == payload.email.strip().lower()))
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    token = create_access_token(user_id=user.id, company_id=user.company_id, role=user.role)
    return TokenResponse(access_token=token, user=UserResponse.model_validate(user))


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_company_user(
    payload: UserCreateRequest,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> UserResponse:
    """Allow a company admin to create an additional user inside their own tenant."""
    normalized_email = payload.email.strip().lower()
    if db.scalar(select(User).where(User.email == normalized_email)) is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered.")

    new_user = User(
        company_id=current_user.company_id,
        email=normalized_email,
        full_name=payload.full_name.strip(),
        role=payload.role,
        password_hash=hash_password(payload.password),
    )
    db.add(new_user)
    db.flush()

    db.add(
        AuditLog(
            company_id=current_user.company_id,
            user_id=current_user.id,
            action="USER_CREATED",
            resource=f"user:{new_user.id}",
            detail=f"Created user {new_user.email} with role '{new_user.role}'",
        )
    )
    db.commit()
    db.refresh(new_user)
    return UserResponse.model_validate(new_user)


@router.get("/me", response_model=UserResponse)
def read_me(current_user: User = Depends(get_current_user)) -> UserResponse:
    """Return profile information for the authenticated user."""
    return UserResponse.model_validate(current_user)
