"""Serve the real app on localhost:8199 backed by an embedded ClickHouse (for UI testing without Docker)."""
import os, sys, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
os.environ.update(APP_USER="u", APP_PASS="p")
from chdb import session
import db
S = session.Session(os.environ.get("TEST_DB", "/tmp/chdata/db")); S.query("USE spf")
lit = lambda v: ("[" + ",".join("'" + x.replace("\\", "\\\\").replace("'", "\\'") + "'" for x in v) + "]") if isinstance(v, list) else str(v)
def rows(sql, params):
    from fastapi import HTTPException
    try: out = S.query(sql, "JSONCompact", params={k: lit(v) for k, v in params.items()})
    except Exception as e: raise HTTPException(400, str(e).splitlines()[0][:300])
    j = json.loads(str(out)); return [c["name"] for c in j["meta"]], j["data"]
db.rows = rows
db.stream = lambda sql, params, fmt: iter([bytes(S.query(sql, fmt, params={k: lit(v) for k, v in params.items()}).bytes())])
import uvicorn, main
uvicorn.run(main.app, host="127.0.0.1", port=8199, log_level="warning")
