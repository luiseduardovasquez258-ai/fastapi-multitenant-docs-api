"""Pydantic v2 request and response schemas."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

RoleType = Literal["admin", "editor", "viewer"]


class CompanyRegisterRequest(BaseModel):
    company_name: str = Field(min_length=2, max_length=150)
    tax_id: str = Field(min_length=5, max_length=32)
    admin_email: str = Field(min_length=5, max_length=200)
    admin_full_name: str = Field(min_length=2, max_length=150)
    admin_password: str = Field(min_length=8, max_length=128)


class UserCreateRequest(BaseModel):
    email: str = Field(min_length=5, max_length=200)
    full_name: str = Field(min_length=2, max_length=150)
    role: RoleType
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str
    password: str


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    company_id: int
    email: str
    full_name: str
    role: RoleType
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


class DocumentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    company_id: int
    title: str
    category: str
    notes: str
    version: int
    sha256_hash: str
    size_bytes: int
    uploaded_by: int
    created_at: datetime


class PaginatedDocumentsResponse(BaseModel):
    items: list[DocumentResponse]
    total: int
    page: int
    page_size: int


class IntegrityVerifyResponse(BaseModel):
    document_id: int
    title: str
    version: int
    expected_sha256: str
    actual_sha256: str
    valid: bool


class CsvRowError(BaseModel):
    row_number: int
    error: str


class CsvImportResponse(BaseModel):
    inserted_count: int
    error_count: int
    errors: list[CsvRowError]
    inserted_documents: list[DocumentResponse]


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    company_id: int
    user_id: int
    action: str
    resource: str
    detail: str
    created_at: datetime


class PaginatedAuditResponse(BaseModel):
    items: list[AuditLogResponse]
    total: int
    page: int
    page_size: int
