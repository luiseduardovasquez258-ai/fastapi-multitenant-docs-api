# Multi-Tenant Document & Audit API (FastAPI + SQLAlchemy)

API REST multiempresa construida en **Python, FastAPI y SQLAlchemy 2.0** para gestionar documentos versionados con aislamiento estricto por empresa, control de accesos basado en roles (RBAC), verificación criptográfica de integridad (SHA-256), importación CSV validada por fila y registro de auditoría.

## Características principales

- **Aislamiento multiempresa (multi-tenant):** cada empresa registrada (`Company`) posee sus propios usuarios, documentos y bitácora de auditoría; las consultas filtran obligatoriamente por `company_id` proveniente del token JWT.
- **Autenticación y RBAC:** tokens Bearer JWT (`HS256`), hash de contraseñas con `PBKDF2-HMAC-SHA256` y sal aleatoria por usuario, y tres niveles de permisos (`admin`, `editor`, `viewer`).
- **Versionado e integridad SHA-256:** al subir un documento con un título existente dentro de la misma empresa se incrementa automáticamente la versión (`v1`, `v2`, ...) y se almacena su huella SHA-256 para verificación posterior.
- **Importación CSV validada por fila:** procesa lotes CSV en UTF-8 reportando errores exactos por número de fila sin interrumpir el registro de las filas válidas.
- **Trazabilidad de auditoría:** registro append-only (`AuditLog`) accesible solo para administradores del tenant.

## Estructura del proyecto

```text
.
├── .github/workflows/ci.yml   # Integración continua con pytest
├── app/
│   ├── config.py              # Configuración por variables de entorno
│   ├── database.py            # Motor SQLAlchemy y sesiones
│   ├── deps.py                # Dependencias JWT y validación RBAC
│   ├── main.py                # Instancia FastAPI y lifespan
│   ├── models.py              # Modelos Company, User, Document y AuditLog
│   ├── schemas.py             # Esquemas Pydantic v2
│   ├── security.py            # PBKDF2-SHA256, JWT y cálculo SHA-256
│   └── routers/
│       ├── auth.py            # Registro de empresa, login y gestión de usuarios
│       ├── documents.py       # Subida, listado paginado, verificación SHA-256 e importación CSV
│       └── audit.py           # Consulta paginada de auditoría (solo admin)
└── tests/
    ├── conftest.py
    ├── test_auth_and_rbac.py
    └── test_documents_and_audit.py
```

## Endpoints principales

| Método | Ruta | Rol requerido | Descripción |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Público | Verificación de estado del servicio |
| `POST` | `/auth/register-company` | Público | Registra una empresa y su administrador inicial |
| `POST` | `/auth/login` | Público | Autentica usuario y devuelve JWT Bearer |
| `POST` | `/auth/users` | `admin` | Crea usuarios (`admin`, `editor`, `viewer`) dentro del tenant |
| `GET` | `/auth/me` | Autenticado | Devuelve el perfil del usuario autenticado |
| `POST` | `/documents` | `admin`, `editor` | Sube un archivo, calcula SHA-256 y asigna versión |
| `GET` | `/documents` | Autenticado | Lista documentos de la empresa con filtros y paginación |
| `POST` | `/documents/{id}/verify` | Autenticado | Verifica integridad comparando SHA-256 del archivo enviado |
| `POST` | `/documents/import-csv` | `admin`, `editor` | Valida e importa lote CSV reportando errores por fila |
| `GET` | `/audit` | `admin` | Consulta registros de auditoría de la empresa |

## Ejecución local

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux / macOS: source .venv/bin/activate
pip install -e ".[dev]"

# Iniciar servidor
uvicorn app.main:app --reload

# Ejecutar pruebas automatizadas
pytest -v
```
