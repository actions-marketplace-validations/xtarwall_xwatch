import subprocess
from urllib.parse import urlparse

import requests
from flask import Flask, abort, jsonify, request
from flask_login import current_user, login_required
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text

app = Flask(__name__)
db = SQLAlchemy(app)
ALLOWED_HOSTS = {"api.example.com", "cdn.example.com"}


@app.post("/admin/role")
@login_required
def set_role():
    if current_user.role != "admin":
        abort(403)
    data = request.get_json()
    db.session.execute(text("UPDATE users SET role = :role WHERE id = :id"), {"role": data["role"], "id": data["user_id"]})
    db.session.commit()
    return jsonify(ok=True)


@app.get("/api/ping")
@login_required
def ping():
    host = request.args.get("host", "")
    out = subprocess.run(["ping", "-c", "1", host], capture_output=True, check=False).stdout
    return out


@app.get("/api/preview")
@login_required
def preview():
    url = request.args.get("url", "")
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        abort(400)
    return requests.get(url, timeout=5).text


@app.get("/api/users/<int:user_id>")
@login_required
def get_user(user_id):
    row = db.session.execute(
        text("SELECT id, email, role FROM users WHERE id = :id AND owner_id = :owner"),
        {"id": user_id, "owner": current_user.id},
    ).mappings().first()
    if row is None:
        abort(404)
    return jsonify(dict(row))
