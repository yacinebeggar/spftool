"""Small persistent settings store (JSON file on a mounted volume) + password hashing."""
import hashlib
import hmac
import json
import os
import secrets
import threading
from pathlib import Path

PATH = Path(os.environ.get("SETTINGS_PATH", "/data/settings.json"))
_lock = threading.Lock()


def load() -> dict:
    try:
        return json.loads(PATH.read_text())
    except Exception:
        return {}


def save(**kv) -> dict:
    with _lock:
        d = load()
        d.update(kv)
        PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(d))
        os.chmod(tmp, 0o600)           # holds the API token
        tmp.replace(PATH)
        return d


def hash_pw(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1)
    return salt.hex() + "$" + h.hex()


def check_pw(pw: str, stored: str) -> bool:
    try:
        salt, h = stored.split("$")
        got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1).hex()
        return hmac.compare_digest(got, h)
    except Exception:
        return False
