"""FastAPI application entry point."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.database import Base, engine
from app.routers import audit, auth, documents


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Ensure database tables exist on application startup."""
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="Multi-Tenant Document & Audit API",
    version="0.1.0",
    description="API REST multiempresa con JWT, RBAC, versionado documental, verificación SHA-256 y trazabilidad.",
    lifespan=lifespan,
)

app.include_router(auth.router)
app.include_router(documents.router)
app.include_router(audit.router)


@app.get("/health", tags=["Health"])
def health_check() -> dict[str, str]:
    """Liveness probe endpoint."""
    return {"status": "ok"}
