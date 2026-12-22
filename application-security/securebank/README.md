# SecureBank

Course: Application Security

A small online-banking web app built with **Django**, with security designed in from the start.
The goal was to implement common banking features (registration, login, deposits, withdrawals,
transfers) and then **attack the app myself** until the findings were fixed.

> ⚠️ This is an educational project. It runs locally (SQLite, Django dev server behind nginx)
> and is not meant for production. `DEBUG` is off unless you enable it in `.env`.

## Features

- Customer registration, login and dashboard
- Deposits, withdrawals and transfers between customers (by recipient email)
- Role-based access: **customer** and **admin**
- Admin-only view of a **tamper-evident transaction log**

## Security controls

| Area | What I did |
|---|---|
| Authentication | Django auth plus a custom complex-password validator, on top of Django's built-in validators |
| MFA | TOTP (Google Authenticator–compatible) with QR-code enrolment via `pyotp` / `qrcode` |
| Brute-force protection | `django-axes`: 5 failed logins cause a 15-minute lockout, tracked per **username** (switching IPs doesn't help) and per **IP** (stops password spraying across many usernames) |
| Access control | Role checks on every sensitive view. Customers can't reach admin pages or the transaction log |
| CSRF | Django CSRF middleware. Requests with the token removed are rejected with 403 |
| XSS | Template auto-escaping, input validation and a strict **Content-Security-Policy** (`default-src 'self'`, `frame-ancestors 'none'`) |
| Clickjacking | `X-Frame-Options` plus CSP `frame-ancestors` |
| Sessions & cookies | `Secure`, `HttpOnly` and `SameSite=Lax` cookies. HSTS |
| Transport | Nginx reverse proxy that enforces HTTPS (HTTP is redirected with 301). See [`deploy/nginx/securebank.conf`](deploy/nginx/securebank.conf) |
| Transaction integrity | Atomic DB transactions, idempotency keys and concurrency handling (no double-spend), plus balance limits and explicit rejection codes |
| Audit log | Every operation is written to a **hash-chained log signed with HMAC-SHA256**. Changing any entry breaks the chain |
| Secrets & config | Secret key and audit-log key are loaded from `.env` (the app refuses to start without them). `DEBUG` and `ALLOWED_HOSTS` are configured through the environment |

## Security testing

I worked in a *build → test → fix → retest* loop and tested on four levels:

- **Manual testing**: access control, business logic, CSRF token removal, XSS payloads
- **DAST**: [OWASP ZAP](https://www.zaproxy.org/) passive and active scans (unauthenticated and as a logged-in customer)
- **SAST**: Bandit
- **Dependency audit**: pip-audit

After remediation the ZAP scans showed **no High or Medium alerts**. The full ZAP report (passive, authenticated active, and after-remediation scans) is in [`docs/zap/`](docs/zap). Session cookies and test credentials have been redacted.

| | |
|---|---|
| ![CSRF 403](docs/screenshots/csrf-token-missing-403.png) | ![XSS blocked](docs/screenshots/xss-username-blocked.png) |
| Request with the CSRF token removed → 403 | XSS payload in the username is rejected |
| ![Admin only](docs/screenshots/admin-only-access-denied.png) | ![Log denied](docs/screenshots/transaction-log-access-denied.png) |
| Customer blocked from an admin page | Customer blocked from the transaction log |

## Running locally

Requires Python 3.12+.

```bash
git clone https://github.com/tempukoarmjeqxyh/Security-Projects-UPC-MSc-Cybersecurity.git
cd Security-Projects-UPC-MSc-Cybersecurity/application-security/securebank
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env            # then fill in the two keys
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Open http://127.0.0.1:8000/. Session and CSRF cookies are `Secure`, so for the full experience
run it behind the nginx HTTPS config. You can generate a self-signed certificate for local testing:

```bash
sudo mkdir -p /etc/nginx/certs
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=127.0.0.1" \
  -keyout /etc/nginx/certs/securebank-server.key -out /etc/nginx/certs/securebank-server.crt
sudo cp deploy/nginx/securebank.conf /etc/nginx/conf.d/
sudo nginx -s reload
```

Run the tests:

```bash
python manage.py test
```

## Project structure

```
accounts/          registration, login, MFA, roles, password validator
banking/           bank accounts and the operations UI
transactions/      deposit / withdraw / transfer services (atomic, idempotent) + tests
transaction_log/   HMAC hash-chained audit log
securebank_project/ settings and URL config
deploy/nginx/      HTTPS reverse-proxy config
docs/              ZAP reports and test screenshots
```
