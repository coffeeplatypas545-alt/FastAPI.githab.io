import hashlib
import inspect
import time

import pytest
from fastapi.testclient import TestClient

import database as db
from app import app
from cipher import (
    ALPHABET,
    build_matrix,
    decrypt_text,
    encrypt_text,
    find_position,
    normalize_text,
)

client = TestClient(app)

MAIN_MAP = {
    "M1": {"name": "Нормализация", "target": "cipher.normalize_text"},
    "M2": {"name": "Матрица 5x5", "target": "cipher.build_matrix"},
    "M3": {"name": "Поиск позиции", "target": "cipher.find_position"},
    "M4": {"name": "Шифрование", "target": "cipher.encrypt_text"},
    "M5": {"name": "Расшифровка", "target": "cipher.decrypt_text"},
    "M6": {"name": "Регистрация", "target": "app./register"},
    "M7": {"name": "Логин", "target": "app./login"},
    "M8": {"name": "Проверка подписи", "target": "auth.verify_signature"},
    "M9": {"name": "Эндпоинт /encrypt", "target": "app.api_encrypt"},
    "M10": {"name": "Эндпоинт /decrypt", "target": "app.api_decrypt"},
    "M11": {"name": "Главная страница", "target": "app.index"},
}

TEST_CASES = [
    ("TC-01", "M1", 'normalize_text("joker")', '"IOKER"'),
    ("TC-02", "M1", 'normalize_text("QUEEN")', '"QUEEN"'),
    ("TC-03", "M1", 'normalize_text("Привет, World! 123")', '"WORLD"'),
    ("TC-04", "M1", 'normalize_text("")', '""'),
    ("TC-05", "M2", 'build_matrix("KEY")', "5x5"),
    ("TC-06", "M2", 'build_matrix("KEY")', "набор = ALPHABET"),
    ("TC-07", "M2", 'build_matrix("KEY")', 'нет "J"'),
    ("TC-08", "M2", 'build_matrix("KEY")', 'есть "Q"'),
    ("TC-09", "M2", 'build_matrix("KEY")', "K, E, Y впереди"),
    ("TC-10", "M2", 'build_matrix("AABBCC")', "A, B, C по одному"),
    ("TC-11", "M3", 'find_position(m, "K")', "позиция K"),
    ("TC-12", "M3", 'find_position(m, "J")', "ValueError"),
    ("TC-13", "M4", 'encrypt_text("HELLO","KEY")', "tuple, матрица 5x5"),
    ("TC-14", "M4", 'encrypt_text("HELLO","KEY")', "чётная длина"),
    ("TC-15", "M4", 'encrypt_text("LL","KEY")', "длина 4"),
    ("TC-16", "M4", 'encrypt_text("","KEY")', "ValueError"),
    ("TC-17", "M4", 'encrypt_text("HELLO","")', "ValueError"),
    ("TC-18", "M4", "encrypt + decrypt HELLO", 'начинается с "HELLO"'),
    ("TC-19", "M5", 'decrypt_text("ABC","KEY")', "ValueError"),
    ("TC-20", "M5", 'decrypt_text("","KEY")', "ValueError"),
    ("TC-21", "M6", "POST /register alice/secret", "201 + api_key"),
    ("TC-22", "M6", "повторная регистрация alice", "409"),
    ("TC-23", "M7", "POST /login alice/secret", "200 + api_key"),
    ("TC-24", "M7", "POST /login alice/wrong", "401"),
    ("TC-25", "M7", "POST /login nobody/x", "401"),
    ("TC-26", "M8", "POST /encrypt без Authorization", "401"),
    ("TC-27", "M8", "POST /encrypt Bad scheme", "401"),
    ("TC-28", "M8", "POST /encrypt неверный хэш", "403"),
    ("TC-29", "M8", "подпись для HELLO, отправлен WORLD", "403"),
    ("TC-30", "M8", "подпись для KEY, отправлен OTHER", "403"),
    ("TC-31", "M9", "POST /encrypt с валидной подписью", "200 + result + matrix"),
    ("TC-32", "M9", "POST /encrypt пустой текст с подписью", "400"),
    ("TC-33", "M10", "POST /decrypt нечётная длина с подписью", "400"),
    ("TC-34", "M10", "POST /encrypt -> POST /decrypt", "начинается с HELLOWORLD"),
    ("TC-35", "M11", "GET /", "200, text/html, заголовок"),
    ("TC-36", "M8", "POST /encrypt с просроченным временем", "403"),
]


def pytest_configure(config):
    config.addinivalue_line("markers", "tc(id, block): тест-кейс из карты")


@pytest.fixture(autouse=True)
def clean_db(tmp_path, monkeypatch):
    db_path = tmp_path / "test.db"
    monkeypatch.setattr(db, "DB_PATH", db_path)
    db.init_db()
    yield


def register_and_get_key(username="alice", password="secret"):
    r = client.post("/register", json={"username": username, "password": password})
    assert r.status_code == 201, r.text
    return r.json()["api_key"]


def auth_headers(text, key, api_key, t=None):
    if t is None:
        t = str(int(time.time()))
    raw = api_key + text + key + t
    h = hashlib.sha256(raw.encode()).hexdigest()
    return {"Authorization": f"Signature {h}", "X-Time": t}


@pytest.mark.tc("TC-01", "M1")
def test_normalize_j_to_i():
    assert normalize_text("joker") == "IOKER"


@pytest.mark.tc("TC-02", "M1")
def test_normalize_keeps_q():
    assert normalize_text("QUEEN") == "QUEEN"


@pytest.mark.tc("TC-03", "M1")
def test_normalize_strips_other():
    assert normalize_text("Привет, World! 123") == "WORLD"


@pytest.mark.tc("TC-04", "M1")
def test_normalize_empty():
    assert normalize_text("") == ""


@pytest.mark.tc("TC-05", "M2")
def test_matrix_size():
    m = build_matrix("KEY")
    assert len(m) == 5 and all(len(r) == 5 for r in m)


@pytest.mark.tc("TC-06", "M2")
def test_matrix_all_letters():
    m = build_matrix("KEY")
    assert sorted(c for r in m for c in r) == sorted(ALPHABET)


@pytest.mark.tc("TC-07", "M2")
def test_matrix_no_j():
    assert "J" not in [c for r in build_matrix("KEY") for c in r]


@pytest.mark.tc("TC-08", "M2")
def test_matrix_keeps_q():
    assert "Q" in [c for r in build_matrix("KEY") for c in r]


@pytest.mark.tc("TC-09", "M2")
def test_matrix_key_first():
    m = build_matrix("KEY")
    assert m[0][:3] == ["K", "E", "Y"]


@pytest.mark.tc("TC-10", "M2")
def test_matrix_dedup():
    flat = [c for r in build_matrix("AABBCC") for c in r]
    assert flat.count("A") == 1 and flat.count("B") == 1 and flat.count("C") == 1


@pytest.mark.tc("TC-11", "M3")
def test_find_position_ok():
    m = build_matrix("KEY")
    r, c = find_position(m, "K")
    assert m[r][c] == "K"


@pytest.mark.tc("TC-12", "M3")
def test_find_position_missing():
    with pytest.raises(ValueError):
        find_position(build_matrix("KEY"), "J")


@pytest.mark.tc("TC-13", "M4")
def test_encrypt_returns():
    res, m = encrypt_text("HELLO", "KEY")
    assert isinstance(res, str) and len(m) == 5


@pytest.mark.tc("TC-14", "M4")
def test_encrypt_even():
    assert len(encrypt_text("HELLO", "KEY")[0]) % 2 == 0


@pytest.mark.tc("TC-15", "M4")
def test_encrypt_double_letter_padded():
    res, _ = encrypt_text("LL", "KEY")
    assert len(res) == 4


@pytest.mark.tc("TC-16", "M4")
def test_encrypt_empty_text():
    with pytest.raises(ValueError):
        encrypt_text("", "KEY")


@pytest.mark.tc("TC-17", "M4")
def test_encrypt_empty_key():
    with pytest.raises(ValueError):
        encrypt_text("HELLO", "")


@pytest.mark.tc("TC-18", "M4")
def test_roundtrip():
    enc, _ = encrypt_text("HELLO", "KEY")
    dec, _ = decrypt_text(enc, "KEY")
    assert dec.startswith("HELLO")


@pytest.mark.tc("TC-19", "M5")
def test_decrypt_odd():
    with pytest.raises(ValueError):
        decrypt_text("ABC", "KEY")


@pytest.mark.tc("TC-20", "M5")
def test_decrypt_empty():
    with pytest.raises(ValueError):
        decrypt_text("", "KEY")


@pytest.mark.tc("TC-21", "M6")
def test_register_ok():
    r = client.post("/register", json={"username": "alice", "password": "secret"})
    assert r.status_code == 201
    assert "api_key" in r.json()


@pytest.mark.tc("TC-22", "M6")
def test_register_duplicate():
    client.post("/register", json={"username": "alice", "password": "secret"})
    r = client.post("/register", json={"username": "alice", "password": "another"})
    assert r.status_code == 409


@pytest.mark.tc("TC-23", "M7")
def test_login_ok():
    client.post("/register", json={"username": "alice", "password": "secret"})
    r = client.post("/login", json={"username": "alice", "password": "secret"})
    assert r.status_code == 200
    assert "api_key" in r.json()


@pytest.mark.tc("TC-24", "M7")
def test_login_bad_password():
    client.post("/register", json={"username": "alice", "password": "secret"})
    r = client.post("/login", json={"username": "alice", "password": "wrong"})
    assert r.status_code == 401


@pytest.mark.tc("TC-25", "M7")
def test_login_unknown():
    r = client.post("/login", json={"username": "nobody", "password": "x"})
    assert r.status_code == 401


@pytest.mark.tc("TC-26", "M8")
def test_no_auth_header():
    r = client.post("/encrypt", json={"text": "HELLO", "key": "KEY"})
    assert r.status_code == 401


@pytest.mark.tc("TC-27", "M8")
def test_bad_scheme():
    r = client.post("/encrypt", json={"text": "HELLO", "key": "KEY"},
                    headers={"Authorization": "Bearer abc", "X-Time": str(int(time.time()))})
    assert r.status_code == 401


@pytest.mark.tc("TC-28", "M8")
def test_wrong_hash():
    register_and_get_key()
    r = client.post("/encrypt", json={"text": "HELLO", "key": "KEY"},
                    headers={"Authorization": "Signature deadbeef", "X-Time": str(int(time.time()))})
    assert r.status_code == 403


@pytest.mark.tc("TC-29", "M8")
def test_tampered_text():
    api_key = register_and_get_key()
    r = client.post("/encrypt", json={"text": "WORLD", "key": "KEY"},
                    headers=auth_headers("HELLO", "KEY", api_key))
    assert r.status_code == 403


@pytest.mark.tc("TC-30", "M8")
def test_tampered_key():
    api_key = register_and_get_key()
    r = client.post("/encrypt", json={"text": "HELLO", "key": "OTHER"},
                    headers=auth_headers("HELLO", "KEY", api_key))
    assert r.status_code == 403


@pytest.mark.tc("TC-36", "M8")
def test_expired_time():
    api_key = register_and_get_key()
    old_time = str(int(time.time()) - 400)
    r = client.post("/encrypt", json={"text": "HELLO", "key": "KEY"},
                    headers=auth_headers("HELLO", "KEY", api_key, t=old_time))
    assert r.status_code == 403
    assert "просрочен" in r.text


@pytest.mark.tc("TC-31", "M9")
def test_encrypt_ok():
    api_key = register_and_get_key()
    r = client.post("/encrypt", json={"text": "HELLO", "key": "KEY"},
                    headers=auth_headers("HELLO", "KEY", api_key))
    assert r.status_code == 200
    data = r.json()
    assert "result" in data and len(data["matrix"]) == 5


@pytest.mark.tc("TC-32", "M9")
def test_encrypt_empty_text_400():
    api_key = register_and_get_key()
    r = client.post("/encrypt", json={"text": "", "key": "KEY"},
                    headers=auth_headers("", "KEY", api_key))
    assert r.status_code == 400


@pytest.mark.tc("TC-33", "M10")
def test_decrypt_odd_400():
    api_key = register_and_get_key()
    r = client.post("/decrypt", json={"text": "ABC", "key": "KEY"},
                    headers=auth_headers("ABC", "KEY", api_key))
    assert r.status_code == 400


@pytest.mark.tc("TC-34", "M10")
def test_api_roundtrip():
    api_key = register_and_get_key()
    enc = client.post("/encrypt", json={"text": "HELLOWORLD", "key": "KEY"},
                      headers=auth_headers("HELLOWORLD", "KEY", api_key))
    assert enc.status_code == 200
    encrypted = enc.json()["result"]
    dec = client.post("/decrypt", json={"text": encrypted, "key": "KEY"},
                      headers=auth_headers(encrypted, "KEY", api_key))
    assert dec.status_code == 200
    assert dec.json()["result"].startswith("HELLOWORLD")


@pytest.mark.tc("TC-35", "M11")
def test_index_html():
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "Шифр Плейфера" in r.text


def test_main_map_consistency():
    module = inspect.getmodule(test_main_map_consistency)
    implemented = set()
    for _, fn in inspect.getmembers(module, inspect.isfunction):
        marker = getattr(fn, "pytestmark", None)
        if not marker:
            continue
        for m in marker:
            if m.name == "tc":
                implemented.add(m.args[0])
    declared = {tc[0] for tc in TEST_CASES}
    assert implemented == declared, (
        f"Не реализованы: {sorted(declared - implemented)}, "
        f"лишние: {sorted(implemented - declared)}"
    )
    covered_blocks = {tc[1] for tc in TEST_CASES}
    declared_blocks = set(MAIN_MAP.keys())
    assert covered_blocks == declared_blocks, (
        f"Не покрыты блоки: {sorted(declared_blocks - covered_blocks)}, "
        f"лишние: {sorted(covered_blocks - declared_blocks)}"
    )