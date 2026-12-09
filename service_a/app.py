import base64
import hashlib
import json
import os
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv
from flask import Flask, abort, flash, redirect, render_template, request, send_file, session, url_for
from werkzeug.utils import secure_filename

from common.auth import login_required, logout_from_keycloak, register_oidc

load_dotenv()
BASE_DIR = Path(__file__).resolve().parent
STORAGE_DIR = BASE_DIR / "storage"
STORAGE_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "development-only-change-me")
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MiB demo upload limit
app.config["KEYCLOAK_SERVER_URL"] = os.getenv("KEYCLOAK_SERVER_URL", "http://localhost:8080")
app.config["KEYCLOAK_REALM"] = os.getenv("KEYCLOAK_REALM", "sso-project")

CLIENT_ID = os.getenv("SERVICE_A_CLIENT_ID", "service-a")
CLIENT_SECRET = os.getenv("SERVICE_A_CLIENT_SECRET", "service-a-secret-change-me")
BASE_URL = os.getenv("SERVICE_A_BASE_URL", "http://localhost:5001")
oauth = register_oidc(app, "service-a", CLIENT_ID, CLIENT_SECRET)


def encryption_key():
    encoded = os.getenv("FILE_ENCRYPTION_KEY", "")
    if not encoded or encoded.startswith("REPLACE_"):
        raise RuntimeError("Set FILE_ENCRYPTION_KEY in .env to a base64-encoded 32-byte key.")
    try:
        key = base64.urlsafe_b64decode(encoded.encode())
    except Exception as exc:
        raise RuntimeError("FILE_ENCRYPTION_KEY is not valid base64.") from exc
    if len(key) != 32:
        raise RuntimeError("FILE_ENCRYPTION_KEY must decode to exactly 32 bytes.")
    return key


def user_dir():
    # Avoid putting a user-supplied identifier directly into a filesystem path.
    user_id = session["user"]["sub"].encode("utf-8")
    folder = hashlib.sha256(user_id).hexdigest()
    path = STORAGE_DIR / folder
    path.mkdir(parents=True, exist_ok=True)
    return path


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


@app.get("/dashboard")
def dashboard():
    guard = login_required()
    if guard:
        return guard
    records = []
    for meta_path in user_dir().glob("*.json"):
        try:
            records.append(json.loads(meta_path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    records.sort(key=lambda item: item.get("uploaded_at", ""), reverse=True)
    return render_template("dashboard.html", user=session["user"], records=records)


@app.post("/upload")
def upload():
    guard = login_required()
    if guard:
        return guard
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        flash("업로드할 파일을 선택하세요.", "error")
        return redirect(url_for("dashboard"))

    original_name = secure_filename(uploaded.filename) or "uploaded-file"
    plaintext = uploaded.read()
    if not plaintext:
        flash("빈 파일은 업로드할 수 없습니다.", "error")
        return redirect(url_for("dashboard"))

    key = encryption_key()
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    file_id = uuid.uuid4().hex
    folder = user_dir()
    (folder / f"{file_id}.enc").write_bytes(nonce + ciphertext)

    metadata = {
        "id": file_id,
        "filename": original_name,
        "size": len(plaintext),
        "sha256": hashlib.sha256(plaintext).hexdigest(),
        "uploaded_at": __import__("datetime").datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    (folder / f"{file_id}.json").write_text(json.dumps(metadata, ensure_ascii=False), encoding="utf-8")
    flash("파일을 AES-256-GCM으로 암호화하여 저장했습니다.", "success")
    return redirect(url_for("dashboard"))


@app.get("/download/<file_id>")
def download(file_id):
    guard = login_required()
    if guard:
        return guard
    if not file_id.isalnum() or len(file_id) != 32:
        abort(404)

    folder = user_dir()
    encrypted_path = folder / f"{file_id}.enc"
    meta_path = folder / f"{file_id}.json"
    if not encrypted_path.is_file() or not meta_path.is_file():
        abort(404)

    stored = encrypted_path.read_bytes()
    if len(stored) < 13:
        abort(400, "Encrypted file is invalid.")
    nonce, ciphertext = stored[:12], stored[12:]
    metadata = json.loads(meta_path.read_text(encoding="utf-8"))
    try:
        plaintext = AESGCM(encryption_key()).decrypt(nonce, ciphertext, None)
    except Exception:
        abort(400, "Decryption/authentication failed.")

    if hashlib.sha256(plaintext).hexdigest() != metadata["sha256"]:
        abort(400, "File integrity check failed.")

    from io import BytesIO
    return send_file(
        BytesIO(plaintext),
        as_attachment=True,
        download_name=metadata["filename"],
        mimetype="application/octet-stream",
    )


@app.post("/logout")
def logout():
    return logout_from_keycloak(oauth, CLIENT_ID, BASE_URL)


@app.errorhandler(413)
def too_large(_error):
    flash("파일 크기는 10 MiB 이하여야 합니다.", "error")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=True)
