import subprocess

import requests
from flask import Flask, jsonify, request
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text

app = Flask(__name__)
db = SQLAlchemy(app)


@app.post("/admin/role")
def set_role():
    data = request.get_json()
    db.session.execute(text("UPDATE users SET role = :role WHERE id = :id"), {"role": data["role"], "id": data["user_id"]})
    db.session.commit()
    return jsonify(ok=True)


@app.get("/api/ping")
def ping():
    host = request.args.get("host")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.get("/api/preview")
def preview():
    url = request.args.get("url")
    return requests.get(url, timeout=5).text


@app.get("/api/users/<int:user_id>")
def get_user(user_id):
    row = db.session.execute(text("SELECT id, email, role FROM users WHERE id = :id"), {"id": user_id}).mappings().first()
    return jsonify(dict(row))
