# RBAC System v2.0 — Industry Edition

> Role-Based Access Control system built with Python Flask, SQLAlchemy, JWT, and enterprise-grade security.

---

## Features

| Feature | Details |
|---|---|
| Architecture | App factory pattern, Blueprints (auth / admin / manager / user / api) |
| ORM | Flask-SQLAlchemy — normalized schema (users, roles, permissions, role_permissions) |
| Auth | Flask-Login sessions + JWT tokens for API |
| Security | CSRF (Flask-WTF), password hashing (Werkzeug), input sanitization (bleach), rate limiting |
| RBAC | Dynamic permission-based decorator — not just role checks |
| Audit Logging | Every action logged with user, IP, timestamp, status, details |
| CSV Export | Admin can export full access logs as CSV |
| Access Requests | Users can request permissions, admins approve/reject |
| Docker | Dockerfile + docker-compose.yml ready |
| REST API | `/api/v1/` endpoints secured with JWT |
| Error Pages | Custom 403, 404, 429, 500 pages |

---

## Project Structure

```
rbac-industry/
├── run.py                          # Entry point
├── config.py                       # Dev / Prod configuration
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
│
└── app/
    ├── __init__.py                 # App factory
    │
    ├── models/
    │   ├── user.py                 # User, AccessLog, AccessRequest
    │   └── role.py                 # Role, Permission, RolePermission
    │
    ├── routes/
    │   ├── auth.py                 # Login, logout, JWT token
    │   ├── admin.py                # Full admin CRUD + CSV export
    │   ├── manager.py              # Manager read/view routes
    │   ├── user.py                 # User profile, password change, access requests
    │   ├── api.py                  # REST API (JWT-protected)
    │   └── errors.py               # 403 / 404 / 429 / 500 handlers
    │
    ├── services/
    │   ├── auth_service.py         # authenticate(), generate_jwt(), change_password()
    │   └── log_service.py          # log_action(), get_logs(), get_stats()
    │
    ├── utils/
    │   ├── decorators.py           # @permission_required, @role_required, @active_required
    │   ├── security.py             # Input validation, password strength
    │   └── __init__.py             # Flask-Login user_loader, context processors
    │
    ├── templates/
    │   ├── base.html               # Sidebar layout
    │   ├── auth/login.html
    │   ├── admin/                  # dashboard, users, logs, permissions, requests
    │   ├── manager/                # dashboard, users, logs, permissions
    │   ├── user/                   # dashboard, profile
    │   └── errors/                 # 403, 404, 429, 500
    │
    └── static/css/style.css        # IBM Plex — terminal/security dark theme
```

---

## Database Schema

```
users             roles             permissions
─────────         ─────             ───────────
id                id                id
username          name              name
email             description       description
full_name         created_at
password_hash
role_id ──────────────────────────────────────────┐
is_active                                         │
last_login        role_permissions                │
created_at        ────────────────                │
                  role_id ◄─────────────────────────┘
                  permission_id ◄── permissions.id
```

---

## Setup

### Option 1 — Python (local)

```bash
pip install -r requirements.txt
python run.py
```

Open http://localhost:5000/auth/login

### Option 2 — Docker

```bash
docker build -t rbac-app .
docker run -p 5000:5000 rbac-app
```

### Option 3 — Docker Compose

```bash
docker-compose up
```

---

## Test Accounts

| Username | Password | Role | Permissions |
|---|---|---|---|
| sanjay | admin123 | admin | All 14 permissions |
| priya | manager123 | manager | 8 permissions |
| rahul | user123 | user | 4 permissions |
| divya | user123 | user | 4 permissions |

---

## REST API

Get a JWT token first:

```bash
curl -X POST http://localhost:5000/auth/token \
  -H "Content-Type: application/json" \
  -d '{"username": "sanjay", "password": "admin123"}'
```

Use the token:

```bash
curl http://localhost:5000/api/v1/me \
  -H "Authorization: Bearer <token>"

curl http://localhost:5000/api/v1/users \
  -H "Authorization: Bearer <token>"

curl http://localhost:5000/api/v1/logs \
  -H "Authorization: Bearer <token>"

curl http://localhost:5000/api/v1/stats \
  -H "Authorization: Bearer <token>"
```

---

## Permission Matrix

| Permission | Admin | Manager | User |
|---|---|---|---|
| view_dashboard | ✓ | ✓ | ✓ |
| view_own_profile | ✓ | ✓ | ✓ |
| change_own_password | ✓ | ✓ | ✓ |
| request_access | ✓ | ✓ | ✓ |
| view_users | ✓ | ✓ | |
| edit_user | ✓ | ✓ | |
| view_logs | ✓ | ✓ | |
| view_permissions | ✓ | ✓ | |
| view_analytics | ✓ | ✓ | |
| add_user | ✓ | | |
| delete_user | ✓ | | |
| export_logs | ✓ | | |
| manage_roles | ✓ | | |
| approve_requests | ✓ | | |

---

## Security Checklist

- [x] Passwords hashed with Werkzeug `generate_password_hash` (PBKDF2-SHA256)
- [x] CSRF protection on all POST forms (Flask-WTF)
- [x] Session cookie: HTTPOnly, SameSite=Lax
- [x] Rate limiting on login (10/min), token (5/min), add_user (20/hr)
- [x] Input sanitization via `bleach` (strips HTML/XSS)
- [x] Username/email/password validation before DB write
- [x] SQL injection prevention via SQLAlchemy ORM (parameterized queries)
- [x] Permission enforcement server-side via decorator (not just UI hiding)
- [x] Every denied access logged with IP address
- [x] Inactive user accounts blocked on login
- [x] Users cannot delete or demote themselves

---

## Interview Explanation

> "I built a scalable RBAC system using Flask with a clean app-factory architecture and blueprint-based separation of concerns. Security features include Werkzeug password hashing, Flask-WTF CSRF protection, bleach input sanitization, and Flask-Limiter rate limiting. The RBAC logic uses a normalized role-permission junction table, enforced server-side via a reusable `@permission_required` decorator. Every user action is audit-logged with IP, timestamp, and status. The system also exposes a JWT-secured REST API for programmatic access, and ships with Docker support for deployment."
