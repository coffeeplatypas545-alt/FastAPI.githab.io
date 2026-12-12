from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

import auth
import database as db
from cipher import decrypt_text, encrypt_text

app = FastAPI(title="Шифр Плейфера")

TEMPLATES_DIR = Path(__file__).with_name("templates")


@app.on_event("startup")
def _startup() -> None:
    db.init_db()


class RegisterData(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=4, max_length=128)


class LoginData(BaseModel):
    username: str
    password: str


class CipherRequest(BaseModel):
    text: str
    key: str


@app.get("/")
def index():
    return FileResponse(TEMPLATES_DIR / "index.html", media_type="text/html")


@app.post("/register", status_code=201)
def register(data: RegisterData):
    api_key = auth.register_user(data.username, data.password)
    return {"username": data.username, "api_key": api_key}


@app.post("/login")
def login(data: LoginData):
    api_key = auth.login_user(data.username, data.password)
    return {"api_key": api_key}


@app.post("/encrypt")
def api_encrypt(
    data: CipherRequest,
    authorization: Optional[str] = Header(None),
    x_time: Optional[str] = Header(None)
):
    user_id = auth.verify_signature(authorization, x_time, data.text, data.key)
    try:
        result, matrix = encrypt_text(data.text, data.key)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    db.add_history(user_id, "encrypt", data.text, data.key, result)
    return {"operation": "encrypt", "result": result, "matrix": matrix}


@app.post("/decrypt")
def api_decrypt(
    data: CipherRequest,
    authorization: Optional[str] = Header(None),
    x_time: Optional[str] = Header(None)
):
    user_id = auth.verify_signature(authorization, x_time, data.text, data.key)
    try:
        result, matrix = decrypt_text(data.text, data.key)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    db.add_history(user_id, "decrypt", data.text, data.key, result)
    return {"operation": "decrypt", "result": result, "matrix": matrix}