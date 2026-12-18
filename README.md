# CodeAlpha_SQLInjectionProtection

Cloud system that protects user data against **SQL injection**, using a **double-layer** security protocol.

CodeAlpha internship, **Task 2: Detecting Data Leaks Using SQL Injection**.

> Version française : [README.fr.md](README.fr.md)

**Live demo:** https://13-37-85-72.sslip.io
*(hosted on a small AWS server; it may be switched off after the evaluation)*

---

## Task requirements and how they are met

| Requirement | Implementation | Files |
|---|---|---|
| Secure user data against SQL injection | Parameterized queries only, read-only connections for every read, input analysis, IP blocking | `base.py`, `detection.py` |
| AES-256 encryption for credentials and sensitive data | E-mails encrypted with **AES-256-GCM** (random nonce, ciphertext bound to its owner). Passwords **hashed** with salted scrypt | `securite.py`, `base.py` |
| Capability code mechanism to run SQL securely and control server access | **HMAC-signed capability tokens**: one action, optionally one resource, short expiry, single use. The server only runs a fixed catalogue of parameterized queries, never SQL sent by the client *(our interpretation of the requirement)* | `capacites.py` |
| Double-layer security protocol | **Layer 1** prevents the attack. **Layer 2** makes the data unreadable if layer 1 is ever bypassed. Both are demonstrated by `attaque.py` | whole project |
| Accessible over the internet, light system requirements | Flask app behind nginx and gunicorn, HTTPS, on one small AWS EC2 instance | `app.py`, `DEPLOIEMENT.md` |

## How a request is processed

```
Browser ──HTTPS──▶ nginx ──▶ gunicorn (127.0.0.1 only) ──▶ Flask ──▶ SQLite
                    │                                       │
          rate limit, real client IP              1. login: input analysis + IP blocking
                                                  2. signed session cookie (30 min)
                                                  3. /api/jeton    : capability token for ONE action
                                                  4. /api/executer : signature, expiry, single use,
                                                                     owner and role are checked
                                                  5. parameterized, read-only query
```

## Features

**Layer 1: preventing the attack**
- Every SQL query is parameterized (`?`). Reads use a connection opened with `mode=ro`, so even a successful injection could not write or delete.
- `LIKE` wildcards (`%`, `_`) typed by users are escaped. The `role` column is also enforced by the database (`CHECK`).
- **Detection** (`detection.py`): 8 rules (always-true conditions, comment tricks, `UNION SELECT`, stacked queries, schema discovery, dangerous functions...). Text is normalized first (`%27`, `/**/`, mixed case) so common disguises do not work. Every attempt is logged with the client IP. An IP is blocked after **5 incidents in 15 minutes**. Honest inputs such as `O'Brien` are not flagged.
- **Capability tokens** (`capacites.py`): HMAC-SHA256 signature checked first, default lifetime 5 minutes (maximum 1 hour), single use enforced by an atomic database insert, revocation, and roles re-checked at execution time. The signing key is different from the AES key, and the program refuses to start if they are equal.
- **Flask hardening** (`app.py`): `HttpOnly` + `SameSite=Lax` cookie (`Secure` over HTTPS), JSON-only requests, 16 KB body limit, strict Content-Security-Policy with a per-request nonce, no `innerHTML`, generic error messages. A wrong password and a detected injection get the **same** response.

**Layer 2: limiting the damage**
- E-mails are stored as AES-256-GCM ciphertext. Passwords are stored as salted scrypt hashes. A stolen database is unreadable without the key.

**Server hardening** (see `DEPLOIEMENT.md`)
- gunicorn listens on `127.0.0.1` only; nginx limits logins to 10 per minute per IP and overwrites `X-Forwarded-For`, so an attacker cannot forge their IP. The service runs as an unprivileged user with systemd restrictions. Secrets live in a root-only file, never in the code.

## Project structure

| File | Role |
|---|---|
| `securite.py` | AES-256-GCM encryption and scrypt hashing |
| `base.py` | SQLite database, users, login, search, security event log |
| `detection.py` | Injection detection, logging, IP blocking |
| `capacites.py` | Capability tokens |
| `app.py` | Flask web application and API |
| `creer_utilisateur.py` | Creates a user from the terminal (password typed without echo) |
| `demo_vulnerable.py` | **Intentionally vulnerable** code, for the demonstration only |
| `attaque.py`, `demo_capacites.py` | Demonstrations (see below) |
| `test_*.py` | 145 automated tests |
| `installer_serveur.sh`, `app-web.service`, `nginx_app.conf`, `creer_utilisateur_serveur.sh` | Server deployment kit |
| `DEPLOIEMENT.md` | Step-by-step AWS guide (in French) |

## Quick start (local)

Tested with Python 3.12.

```bash
git clone https://github.com/Hichem1604/CodeAlpha_SQLInjectionProtection.git
cd CodeAlpha_SQLInjectionProtection
python -m venv venv
# Windows: .\venv\Scripts\Activate.ps1      Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
```

Three different secret keys are required. Generate them yourself and never commit them.

```powershell
# Windows PowerShell
python securite.py      # prints an AES-256 key: copy only the key
$env:APP_ENCRYPTION_KEY = "<the key printed above>"
$env:APP_CAPABILITY_KEY = python -c "import securite; print(securite.generer_cle())"
$env:APP_SECRET_KEY     = python -c "import secrets; print(secrets.token_hex(32))"
```

```bash
# Linux / macOS
export APP_ENCRYPTION_KEY="<a key from: python securite.py>"
export APP_CAPABILITY_KEY="$(python -c 'import securite; print(securite.generer_cle())')"
export APP_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

Keep `APP_ENCRYPTION_KEY` unchanged once users exist: a new key makes the stored e-mails unreadable.

```bash
python creer_utilisateur.py admin admin@example.com --role admin   # password: 10 characters minimum
python app.py                                                      # http://127.0.0.1:5000
```

## Demonstrations

```bash
python attaque.py          # same attacks against the vulnerable and the secure version
python demo_capacites.py   # capability tokens: replay, forgery and privilege escalation refused
```

`attaque.py` ends with **5 attacks out of 6 successful on the vulnerable version, 0 out of 6 on the secure one**. The sixth (stacked queries) is refused by SQLite itself on the vulnerable version, but the flaw would exist on engines that accept several statements.

To try it on the website, type this in the search box: `' UNION SELECT nom_utilisateur, mot_de_passe_hash FROM utilisateurs --`. The result is empty, and the admin button **"Journal de sécurité"** (the web page is in French) shows an `injection_detectee` event with your IP.

## API

| Route | Purpose |
|---|---|
| `GET /` | Web page |
| `GET /sante` | Health check |
| `POST /api/connexion` | Log in (analysis, IP blocking, session) |
| `POST /api/deconnexion` | Log out |
| `GET /api/moi` | Who is logged in |
| `POST /api/jeton` | Get a capability token for one action (`rechercher`, `lire_profil`, `lister`, `journal`) |
| `POST /api/executer` | Run the action with a token |

## Tests

```bash
python -m pytest -q        # 145 passed
```

Includes attack payloads that must be detected, honest inputs that must not, token forgery, replay and expiry, cookie and header checks, and consistency between the application and the deployment files. Each protection was also **deliberately broken one at a time** to check that at least one test fails.

## Deployment on AWS

`installer_serveur.sh` installs everything on an Ubuntu server (gunicorn, nginx, HTTPS with Let's Encrypt) and never regenerates existing keys. See [`DEPLOIEMENT.md`](DEPLOIEMENT.md) for the full procedure, costs and troubleshooting.

| Environment variable | Purpose |
|---|---|
| `APP_ENCRYPTION_KEY` | AES-256 key for e-mails |
| `APP_CAPABILITY_KEY` | Signing key for capability tokens |
| `APP_SECRET_KEY` | Signing key for the session cookie |
| `APP_DB_PATH` | Database file location |
| `APP_HTTPS=1` | Cookie only sent over HTTPS |
| `APP_PROXY_HOPS=1` | One trusted proxy (nginx): read the client IP from `X-Forwarded-For` |

## Limitations

- Detection is a monitoring layer and can be bypassed: **the parameterized queries are the real defence**.
- A password containing a suspicious pattern is refused at login, even if correct (price of a cautious detection).
- SQLite fits a single server. Several servers would need a shared database such as PostgreSQL.
- The event log grows without limit and needs a purge policy in production.
- `demo_vulnerable.py` is vulnerable on purpose. Never deploy it.

## Author

**Hichem Moussaoui**, CodeAlpha intern. LinkedIn: https://www.linkedin.com/in/hichem-moussaoui

