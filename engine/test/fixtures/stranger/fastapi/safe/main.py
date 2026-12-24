import subprocess
from urllib.parse import urlparse

import httpx
from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy.orm import Session

from auth import get_current_user, require_admin
from db import User, get_db

app = FastAPI()
ALLOWED_HOSTS = {"api.example.com", "cdn.example.com"}


@app.post("/admin/role")
def set_role(user_id: int, role: str, db: Session = Depends(get_db), admin=Depends(require_admin)):
    user = db.get(User, user_id)
    user.role = role
    db.commit()
    return {"ok": True}


@app.get("/api/ping")
def ping(host: str, current_user=Depends(get_current_user)):
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True)
    return {"out": result.stdout.decode()}


@app.get("/api/preview")
async def preview(url: str, current_user=Depends(get_current_user)):
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        raise HTTPException(status_code=400)
    async with httpx.AsyncClient() as client:
        r = await client.get(url)
    return {"body": r.text}


@app.get("/api/users/{user_id}")
def get_user(user_id: int, db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    user = db.query(User).filter(User.id == user_id, User.owner_id == current_user.id).first()
    if user is None:
        raise HTTPException(status_code=404)
    return {"id": user.id, "email": user.email, "role": user.role}
