# Keycloak SSO - Service A & Service B

Two independent Flask web applications using one Keycloak realm for Single Sign-On.

- Service A (`http://localhost:5001`): per-user encrypted file storage (AES-256-GCM).
- Service B (`http://localhost:5002`): user/token information and RS256 JWT signature verification.
- Keycloak (`http://localhost:8080`): shared OpenID Connect identity provider.

## 1. Requirements

- Docker Desktop (or Docker Engine + Compose)
- Python 3.10+
- A modern browser

## 2. Configure environment

From this directory:

### Windows PowerShell
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Generate a 32-byte AES key:
```powershell
py -c "import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```
Copy the printed value into `FILE_ENCRYPTION_KEY` in `.env`.
Also replace `FLASK_SECRET_KEY` with a long random value.

### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Generate the AES key:
```bash
python -c "import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```

## 3. Start Keycloak

```bash
docker compose up -d
```

Open `http://localhost:8080` and sign in to the administration console:
- Username: `admin`
- Password: `admin`

The `sso-project` realm is imported automatically. Select it from the realm selector.
A demo user is preconfigured:
- Username: `demo`
- Password: `Demo123!`

The realm import creates two confidential OIDC clients:
- `service-a`
- `service-b`

The client secrets in this demo match `.env.example`. For a real deployment, replace them in both Keycloak and `.env`.

## 4. Run the two services

Open two terminals in the project directory, activate the virtual environment in each, then run:

Terminal 1:
```bash
python service_a/app.py
```

Terminal 2:
```bash
python service_b/app.py
```

Visit:
- Service A: http://localhost:5001
- Service B: http://localhost:5002

## 5. Verify SSO

1. Open Service A in a normal browser window.
2. Click **Sign in** and log in as `demo` / `Demo123!`.
3. Confirm the Service A dashboard appears.
4. Open Service B in the same browser profile.
5. Service B redirects briefly to Keycloak, then returns without asking for credentials because the Keycloak SSO browser session already exists.
6. Use **Log out** from either service. The app clears its local session and redirects to Keycloak's end-session endpoint.
7. Revisit the other service. A fresh login should be required.
8. Open Service B in a separate browser profile or private window. It should require authentication because that browser has no Keycloak SSO cookie.

Important: the browser must use the same hostname consistently (`localhost`). Cookies for `localhost` are not shared with `127.0.0.1`.

## 6. What the crypto features demonstrate

### Service A
- AES-256-GCM encrypts uploaded file bytes before they are written to disk.
- A fresh random 96-bit nonce is generated for each file.
- SHA-256 of the original plaintext is stored as metadata and checked after decryption.
- The AES key is supplied through an environment variable, not stored with uploaded files.

This is a learning/demo implementation. A production service should use managed key storage/KMS, key rotation, backups, malware scanning, strict upload policy, HTTPS, and stronger operational controls.

### Service B
- Displays selected OIDC identity claims and token metadata.
- Verifies the ID token's RS256 signature against Keycloak's published JWKS.
- Also validates issuer, audience, and expiration through PyJWT.

JWT payloads are encoded, not encrypted. Do not put passwords, encryption keys, or other secrets in JWT claims.

## 7. Project structure

```text
keycloak_sso_project/
├── docker-compose.yml
├── .env.example
├── requirements.txt
├── README.md
├── keycloak/
│   └── realm-sso-project.json
├── common/
│   ├── __init__.py
│   └── auth.py
├── service_a/
│   ├── app.py
│   └── templates/
│       ├── base.html
│       ├── index.html
│       └── dashboard.html
└── service_b/
    ├── app.py
    └── templates/
        ├── base.html
        ├── index.html
        └── dashboard.html
```

## 8. Demo limitations / before production

- `start-dev`, HTTP, demo credentials, and fixed demo client secrets are for local testing only.
- Use HTTPS and secure cookie settings in production.
- Configure Keycloak's logout/session policies and test front-channel/back-channel logout if global logout propagation is required.
- Protect state-changing routes against CSRF and apply upload size/type limits appropriate to the deployment.
- Store encryption keys in a secret manager/KMS, not in source control.
- Do not expose raw access tokens or ID tokens in production UI/logs.
