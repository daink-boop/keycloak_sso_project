import os
from urllib.parse import urlencode, urljoin

from authlib.integrations.flask_client import OAuth
from flask import current_app, redirect, request, session, url_for


def register_oidc(app, client_name: str, client_id: str, client_secret: str):
    oauth = OAuth(app)
    server = app.config["KEYCLOAK_SERVER_URL"].rstrip("/")
    realm = app.config["KEYCLOAK_REALM"]
    metadata_url = f"{server}/realms/{realm}/.well-known/openid-configuration"

    oauth.register(
        name="keycloak",
        client_id=client_id,
        client_secret=client_secret,
        server_metadata_url=metadata_url,
        client_kwargs={"scope": "openid profile email"},
    )
    return oauth


def login_required():
    if not session.get("user"):
        return redirect(url_for("login", next=request.full_path))
    return None


def logout_from_keycloak(oauth, client_id: str, base_url: str):
    token = session.get("oidc_token", {})
    id_token = token.get("id_token")
    # Clear this application's local session before leaving the app.
    session.clear()

    metadata = oauth.keycloak.load_server_metadata()
    endpoint = metadata.get("end_session_endpoint")
    if not endpoint:
        return redirect(base_url)

    params = {
        "client_id": client_id,
        "post_logout_redirect_uri": base_url,
    }
    if id_token:
        params["id_token_hint"] = id_token
    return redirect(f"{endpoint}?{urlencode(params)}")


def current_user():
    return session.get("user")
