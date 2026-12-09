import os
from datetime import datetime, timezone

import jwt
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from flask import Flask, redirect, render_template, request, session, url_for
from jwt import PyJWKClient

from common.auth import login_required, logout_from_keycloak, register_oidc

load_dotenv()
app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "development-only-change-me")
app.config["KEYCLOAK_SERVER_URL"] = os.getenv("KEYCLOAK_SERVER_URL", "http://localhost:8080")
app.config["KEYCLOAK_REALM"] = os.getenv("KEYCLOAK_REALM", "sso-project")

CLIENT_ID = os.getenv("SERVICE_B_CLIENT_ID", "service-b")
CLIENT_SECRET = os.getenv("SERVICE_B_CLIENT_SECRET", "service-b-secret-change-me")
BASE_URL = os.getenv("SERVICE_B_BASE_URL", "http://localhost:5002")
SERVER = app.config["KEYCLOAK_SERVER_URL"].rstrip("/")
REALM = app.config["KEYCLOAK_REALM"]
ISSUER = f"{SERVER}/realms/{REALM}"
JWKS_URI = f"{ISSUER}/protocol/openid-connect/certs"

oauth = register_oidc(app, "service-b", CLIENT_ID, CLIENT_SECRET)


@app.get("/")
def index():
    return render_template("index.html", user=session.get("user"))


@app.get("/login")
def login():
    redirect_uri = url_for("callback", _external=True)
    return oauth.keycloak.authorize_redirect(redirect_uri)


@app.get("/callback")
def callback():
    token = oauth.keycloak.authorize_access_token()
    user = token.get("userinfo")
    if not user:
        user = oauth.keycloak.userinfo(token=token)
    session["user"] = dict(user)
    session["oidc_token"] = token
    session.permanent = True
    return redirect(url_for("dashboard"))


def verify_id_token(id_token):
    if not id_token:
        return {"ok": False, "message": "세션에 ID Token이 없습니다."}
    try:
        jwks_client = PyJWKClient(JWKS_URI)
        signing_key = jwks_client.get_signing_key_from_jwt(id_token)
        claims = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=["RS256"],
            audience=CLIENT_ID,
            issuer=ISSUER,
            options={"require": ["exp", "iat", "iss", "sub", "aud"]},
        )
        expires = datetime.fromtimestamp(claims["exp"], tz=timezone.utc).astimezone()
        return {
            "ok": True,
            "message": "RS256 서명 및 iss/aud/exp 검증 성공",
            "algorithm": "RS256",
            "issuer": claims.get("iss"),
            "audience": claims.get("aud"),
            "expires": expires.isoformat(timespec="seconds"),
            "subject": claims.get("sub"),
        }
    except Exception as exc:
        return {"ok": False, "message": f"토큰 검증 실패: {type(exc).__name__}: {exc}"}


@app.get("/dashboard")
def dashboard():
    guard = login_required()
    if guard:
        return guard
    token = session.get("oidc_token", {})
    id_token = token.get("id_token")
    result = verify_id_token(id_token)
    # Show only selected non-secret claims; never render raw access/refresh tokens.
    user = session.get("user", {})
    claims = {
        "preferred_username": user.get("preferred_username"),
        "name": user.get("name"),
        "email": user.get("email"),
        "sub": user.get("sub"),
    }
    return render_template(
        "dashboard.html",
        user=user,
        claims=claims,
        verification=result,
        token_type=token.get("token_type"),
        expires_in=token.get("expires_in"),
    )


@app.post("/logout")
def logout():
    return logout_from_keycloak(oauth, CLIENT_ID, BASE_URL)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5002, debug=True)
