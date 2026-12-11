"""Tests for authentication, RBAC permissions, and multi-tenant isolation."""

from fastapi.testclient import TestClient


def _register_company(client: TestClient, name: str, tax_id: str, email: str, password: str = "StrongPass123!") -> dict:
    resp = client.post(
        "/auth/register-company",
        json={
            "company_name": name,
            "tax_id": tax_id,
            "admin_email": email,
            "admin_full_name": "Admin User",
            "admin_password": password,
        },
    )
    assert resp.status_code == 201
    return resp.json()


def test_register_login_and_me(client: TestClient) -> None:
    reg = _register_company(client, "Empresa Alfa", "1790011223001", "admin@alfa.example")
    token = reg["access_token"]

    me_resp = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == "admin@alfa.example"
    assert me_resp.json()["role"] == "admin"

    login_resp = client.post("/auth/login", json={"email": "admin@alfa.example", "password": "StrongPass123!"})
    assert login_resp.status_code == 200
    assert "access_token" in login_resp.json()

    bad_login = client.post("/auth/login", json={"email": "admin@alfa.example", "password": "WrongPassword"})
    assert bad_login.status_code == 401


def test_unauthenticated_requests_rejected(client: TestClient) -> None:
    assert client.get("/documents").status_code == 401
    assert client.get("/audit").status_code == 401


def test_rbac_viewer_cannot_upload_or_read_audit(client: TestClient) -> None:
    reg = _register_company(client, "Empresa Beta", "1790022334001", "admin@beta.example")
    admin_headers = {"Authorization": f"Bearer {reg['access_token']}"}

    create_viewer = client.post(
        "/auth/users",
        headers=admin_headers,
        json={
            "email": "viewer@beta.example",
            "full_name": "Viewer User",
            "role": "viewer",
            "password": "ViewerPass123!",
        },
    )
    assert create_viewer.status_code == 201

    viewer_login = client.post("/auth/login", json={"email": "viewer@beta.example", "password": "ViewerPass123!"})
    viewer_headers = {"Authorization": f"Bearer {viewer_login.json()['access_token']}"}

    upload_attempt = client.post(
        "/documents",
        headers=viewer_headers,
        data={"title": "Manual SST", "category": "Normativa"},
        files={"file": ("manual.txt", b"contenido de prueba", "text/plain")},
    )
    assert upload_attempt.status_code == 403

    audit_attempt = client.get("/audit", headers=viewer_headers)
    assert audit_attempt.status_code == 403


def test_multitenant_isolation_prevents_cross_company_access(client: TestClient) -> None:
    alfa = _register_company(client, "Empresa Alfa", "1790011223001", "admin@alfa.example")
    beta = _register_company(client, "Empresa Beta", "1790022334001", "admin@beta.example")

    alfa_headers = {"Authorization": f"Bearer {alfa['access_token']}"}
    beta_headers = {"Authorization": f"Bearer {beta['access_token']}"}

    upload = client.post(
        "/documents",
        headers=alfa_headers,
        data={"title": "Reglamento Interno", "category": "Legal"},
        files={"file": ("reglamento.txt", b"archivo confidencial alfa", "text/plain")},
    )
    assert upload.status_code == 201
    doc_id = upload.json()["id"]

    beta_list = client.get("/documents", headers=beta_headers)
    assert beta_list.status_code == 200
    assert beta_list.json()["total"] == 0

    cross_verify = client.post(
        f"/documents/{doc_id}/verify",
        headers=beta_headers,
        files={"file": ("reglamento.txt", b"archivo confidencial alfa", "text/plain")},
    )
    assert cross_verify.status_code == 404
