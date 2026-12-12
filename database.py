import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

DB_PATH = Path(__file__).with_name("playfair.db")


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                api_key TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                operation TEXT NOT NULL,
                source_text TEXT NOT NULL,
                key_word TEXT NOT NULL,
                result_text TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )


def create_user(username: str, password_hash: str, salt: str, api_key: str) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, salt, api_key, created_at) VALUES (?, ?, ?, ?, ?)",
            (username, password_hash, salt, api_key, datetime.utcnow().isoformat()),
        )
        return cur.lastrowid


def get_user_by_username(username: str):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return dict(row) if row else None


def add_history(user_id: int, operation: str, source_text: str, key_word: str, result_text: str) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO history (user_id, operation, source_text, key_word, result_text, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, operation, source_text, key_word, result_text, datetime.utcnow().isoformat()),
        )
        return cur.lastrowid