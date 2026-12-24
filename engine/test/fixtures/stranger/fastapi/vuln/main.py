import subprocess

import httpx
from fastapi import Depends, FastAPI
from sqlalchemy.orm import Session

from db import User, get_db

app = FastAPI()


@app.post("/admin/role")
def set_role(user_id: int, role: str, db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    user.role = role
    db.commit()
    return {"ok": True}


@app.get("/api/ping")
def ping(host: str):
    result = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)
    return {"out": result.stdout.decode()}


@app.get("/api/preview")
async def preview(url: str):
    async with httpx.AsyncClient() as client:
        r = await client.get(url)
    return {"body": r.text}


@app.get("/api/users/{user_id}")
def get_user(user_id: int, db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    return {"id": user.id, "email": user.email, "role": user.role}
