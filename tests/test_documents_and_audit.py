"""Tests for document versioning, SHA-256 verification, CSV batch import, and audit logs."""

import hashlib

from fastapi.testclient import TestClient


def _auth_headers(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/auth/register-company",
        json={
            "company_name": "Empresa Demo",
            "tax_id": "0190099887001",
            "admin_email": "admin@demo.example",
            "admin_full_name": "Luis Demo",
            "admin_password": "DemoPassword123!",
        },
    )
    assert resp.status_code == 201
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_document_versioning_and_sha256_verification(client: TestClient) -> None:
    headers = _auth_headers(client)

    payload_v1 = b"version 1 del plan de emergencia"
    r1 = client.post(
        "/documents",
        headers=headers,
        data={"title": "Plan de Emergencia", "category": "SST", "notes": "Emisión inicial"},
        files={"file": ("plan_v1.txt", payload_v1, "text/plain")},
    )
    assert r1.status_code == 201
    doc1 = r1.json()
    assert doc1["version"] == 1
    assert doc1["sha256_hash"] == hashlib.sha256(payload_v1).hexdigest()

    payload_v2 = b"version 2 actualizada del plan de emergencia"
    r2 = client.post(
        "/documents",
        headers=headers,
        data={"title": "Plan de Emergencia", "category": "SST", "notes": "Actualización anual"},
        files={"file": ("plan_v2.txt", payload_v2, "text/plain")},
    )
    assert r2.status_code == 201
    assert r2.json()["version"] == 2

    ok_verify = client.post(
        f"/documents/{doc1['id']}/verify",
        headers=headers,
        files={"file": ("plan_v1.txt", payload_v1, "text/plain")},
    )
    assert ok_verify.status_code == 200
    assert ok_verify.json()["valid"] is True

    tampered_verify = client.post(
        f"/documents/{doc1['id']}/verify",
        headers=headers,
        files={"file": ("plan_v1.txt", b"contenido alterado", "text/plain")},
    )
    assert tampered_verify.status_code == 200
    assert tampered_verify.json()["valid"] is False


def test_csv_import_validation_and_audit_trail(client: TestClient) -> None:
    headers = _auth_headers(client)

    csv_content = (
        "title,category,notes\n"
        "Matriz de Riesgos,SST,Revisión Q1\n"
        "X,SST,Título demasiado corto\n"
        "Procedimiento Backup,TI,\n"
        "Registro Capacitaciones,S,Categoría muy corta\n"
    ).encode("utf-8")

    import_resp = client.post(
        "/documents/import-csv",
        headers=headers,
        files={"file": ("documentos.csv", csv_content, "text/csv")},
    )
    assert import_resp.status_code == 200
    body = import_resp.json()
    assert body["inserted_count"] == 2
    assert body["error_count"] == 2
    assert [err["row_number"] for err in body["errors"]] == [3, 5]

    list_resp = client.get("/documents?category=SST", headers=headers)
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1

    audit_resp = client.get("/audit", headers=headers)
    assert audit_resp.status_code == 200
    actions = [entry["action"] for entry in audit_resp.json()["items"]]
    assert "COMPANY_REGISTERED" in actions
    assert "CSV_IMPORTED" in actions
