import hashlib
import hmac
import secrets
import time
from typing import Optional

from fastapi import Header, HTTPException

import database as db

PBKDF2_ITERATIONS = 100_000
TIME_WINDOW_SECONDS = 300


def make_salt() -> str:
    return secrets.token_hex(16)


def make_api_key() -> str:
    return secrets.token_urlsafe(32)


def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), PBKDF2_ITERATIONS
    ).hex()


def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    return hmac.compare_digest(hash_password(password, salt), expected_hash)


def register_user(username: str, password: str) -> str:
    if db.get_user_by_username(username):
        raise HTTPException(status_code=409, detail="Пользователь уже существует")
    salt = make_salt()
    password_hash = hash_password(password, salt)
    api_key = make_api_key()
    db.create_user(username, password_hash, salt, api_key)
    return api_key


def login_user(username: str, password: str) -> str:
    user = db.get_user_by_username(username)
    if not user or not verify_password(password, user["salt"], user["password_hash"]):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    return user["api_key"]


def verify_signature(authorization: Optional[str], client_time: Optional[str], text: str, key: str) -> int:
    if not authorization:
        raise HTTPException(status_code=401, detail="Нет заголовка Authorization")
    if not client_time:
        raise HTTPException(status_code=401, detail="Нет заголовка X-Time")

    try:
        scheme, client_hash = authorization.split()
        if scheme != "Signature":
            raise ValueError
    except ValueError:
        raise HTTPException(status_code=401, detail="Неверный формат заголовка")

    try:
        t = int(client_time)
        now = int(time.time())
        if abs(now - t) > TIME_WINDOW_SECONDS:
            raise HTTPException(status_code=403, detail="Запрос просрочен")
    except ValueError:
        raise HTTPException(status_code=401, detail="Неверный формат времени")

    with db.get_conn() as conn:
        users = conn.execute("SELECT id, api_key FROM users").fetchall()

    body = text + key
    for user in users:
        raw_string = user["api_key"] + body + client_time
        server_hash = hashlib.sha256(raw_string.encode()).hexdigest()
        if hmac.compare_digest(server_hash, client_hash):
            return user["id"]

    raise HTTPException(status_code=403, detail="Подпись не совпала")