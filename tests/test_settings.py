"""Settings / password / domains-monitor import tests (embedded ClickHouse + a fake domains-monitor server)."""
import os, sys, json, time, base64, io, zipfile, shutil, threading, http.server
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))
for d in ("/tmp/st_db", "/tmp/st_imp", "/tmp/st_set"): shutil.rmtree(d, ignore_errors=True)
os.makedirs("/tmp/st_imp"); os.makedirs("/tmp/st_set")
TOKEN = "SECRETTOKEN123"

# ---- fake domains-monitor
ZIP = io.BytesIO()
with zipfile.ZipFile(ZIP, "w") as z:
    z.writestr("part1.txt", "".join(f'd{i}.com;"v=spf1 include:x{i%3}.net ~all"\nd{i}.com;"other=1"\n' for i in range(300)))
    z.writestr("part2.txt", "".join(f'e{i}.org\tTXT\t"v=spf1 -all"\n' for i in range(200)))
HITS = []
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == f"/{TOKEN}/dnstxt/full/list/zip/" or self.path == f"/{TOKEN}/dnstxt/dailyupdate/list/zip/":
            HITS.append(self.path); body = ZIP.getvalue(); self.send_response(200); self.end_headers(); self.wfile.write(body)
        elif self.path.startswith(f"/{TOKEN}/dnstxt/weeklyupdate"):   # 200 but not a zip: API-level error text
            self.send_response(200); self.end_headers(); self.wfile.write(f"error: plan does not allow this, token {TOKEN}".encode())
        else:
            self.send_response(403); self.end_headers()
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
os.environ.update(APP_USER="u", APP_PASS="envpass-123", IMPORT_DIR="/tmp/st_imp", CH_IMPORT_PREFIX="/tmp/st_imp",
                  SQL_DIR=os.path.join(ROOT, "sql"), SETTINGS_PATH="/tmp/st_set/settings.json",
                  DM_BASE=f"http://127.0.0.1:{srv.server_port}")

from chdb import session
import db
S = session.Session("/tmp/st_db")
for stmt in [x for x in open(os.path.join(ROOT, "sql", "schema.sql")).read().split(";") if x.strip()]:
    S.query("\n".join(l for l in stmt.splitlines() if not l.strip().startswith("--")))
S.query("USE spf")
def rows(sql, params):
    out = S.query(sql, "JSONCompact", params={k: str(v) for k, v in params.items()})
    j = json.loads(str(out)); return [c["name"] for c in j["meta"]], j["data"]
db.rows, db.command = rows, (lambda sql, timeout=0: S.query(sql))
from fastapi.testclient import TestClient
import main
c = TestClient(main.app)
B = lambda pw: {"Authorization": "Basic " + base64.b64encode(f"u:{pw}".encode()).decode()}
H1 = B("envpass-123")
def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name, extra)
    if not cond: sys.exit(1)
def wait(jid, headers):
    for _ in range(150):
        j = c.get("/api/jobs", headers=headers).json(); j = next(x for x in j if x["id"] == jid)
        if j["state"] in ("done", "error"): return j
        time.sleep(0.2)
    raise SystemExit("job timeout")

s = c.get("/api/settings", headers=H1).json()
check("fresh settings", s == {"dm_token_set": False, "dm_token_hint": "", "password_custom": False, "auto_update": False, "auto_hour": 5, "last_auto": None}, str(s))
check("import without token -> 400", c.post("/api/dm/import", headers=H1, json={"mode": "full"}).status_code == 400)
check("auto-update without token -> 400", c.post("/api/settings", headers=H1, json={"auto_update": True}).status_code == 400)
check("bad token chars -> 400", c.post("/api/settings", headers=H1, json={"dm_token": "a b;c"}).status_code == 400)
r = c.post("/api/settings", headers=H1, json={"dm_token": TOKEN}).json()
check("token saved + masked", r["dm_token_set"] and r["dm_token_hint"].endswith(TOKEN[-4:]) and TOKEN not in json.dumps(r))
check("token never in GET", TOKEN not in c.get("/api/settings", headers=H1).text)
check("settings file private", oct(os.stat("/tmp/st_set/settings.json").st_mode)[-3:] == "600")
check("bad mode -> 400", c.post("/api/dm/import", headers=H1, json={"mode": "../../x"}).status_code == 400)

r = c.post("/api/dm/import", headers=H1, json={"mode": "full"}); check("full import accepted", r.status_code == 200 and TOKEN not in r.text)
j = wait(r.json()["id"], H1); check("full import done: 500 rows (non-SPF skipped)", j["state"] == "done" and j["rows_added"] == 500 and j["bytes"] > 0, str(j))
check("data searchable", c.get("/api/count", headers=H1).json()["count"] == 500)
check("temp files cleaned", os.listdir("/tmp/st_imp") == [])
r = c.post("/api/dm/import", headers=H1, json={"mode": "dailyupdate"}); j = wait(r.json()["id"], H1)
check("daily update re-import merges (no duplicates)", j["state"] == "done" and c.get("/api/count", headers=H1).json()["count"] == 500, str(j))
r = c.post("/api/dm/import", headers=H1, json={"mode": "weeklyupdate"}); j = wait(r.json()["id"], H1)
check("non-zip answer -> error, token scrubbed", j["state"] == "error" and TOKEN not in json.dumps(j) and "***" in j["error"], j["error"])
c.post("/api/settings", headers=H1, json={"dm_token": "WRONGTOKEN99"})
j = wait(c.post("/api/dm/import", headers=H1, json={"mode": "full"}).json()["id"], H1)
check("wrong token -> readable error", j["state"] == "error" and "403" in j["error"], j["error"])
check("job list has no secrets", TOKEN not in c.get("/api/jobs", headers=H1).text and "WRONGTOKEN99" not in c.get("/api/jobs", headers=H1).text)


# ---- table missing (the bug seen in production): the app must create it by itself
c.post("/api/settings", headers=H1, json={"dm_token": TOKEN})
S.query("DROP TABLE spf.records")
j = wait(c.post("/api/dm/import", headers=H1, json={"mode": "full"}).json()["id"], H1)
check("missing table is created automatically", j["state"] == "done" and j["rows_added"] == 500, str(j))
S.query("DROP TABLE spf.records")
r = c.post("/api/upload?name=x.txt", headers=H1, content=b'a.com;"v=spf1 -all"\n'); j = wait(r.json()["id"], H1)
check("plain upload also creates the table", j["state"] == "done" and j["rows_added"] == 1, str(j))
main.ensure_schema()

# ---- failed load keeps the download; the retry does not download again
real_cmd = db.command
def boom(sql, timeout=0):
    if sql.lstrip().startswith("INSERT"): raise RuntimeError("Code: 241. DB::Exception: Memory limit exceeded (simulated)\nstack trace...")
    return real_cmd(sql)
db.command = boom
hits0 = len(HITS)
j = wait(c.post("/api/dm/import", headers=H1, json={"mode": "full"}).json()["id"], H1)
check("load failure shows the real ClickHouse reason", j["state"] == "error" and "Memory limit" in j["error"] and "kept" in j["error"], j["error"])
check("zip kept after failure", os.path.exists("/tmp/st_imp/dm_full.zip") and len(HITS) == hits0 + 1)
db.command = real_cmd
j = wait(c.post("/api/dm/import", headers=H1, json={"mode": "full"}).json()["id"], H1)
check("retry reuses the download (no new request)", j["state"] == "done" and j.get("note", "").startswith("reusing") and len(HITS) == hits0 + 1, str(j))
check("zip removed after success", not os.path.exists("/tmp/st_imp/dm_full.zip") and os.listdir("/tmp/st_imp") == [])

# ---- password change
check("wrong current pw -> 403", c.post("/api/settings", headers=H1, json={"current_password": "nope", "new_password": "longenough-1"}).status_code == 403)
check("short new pw -> 400", c.post("/api/settings", headers=H1, json={"current_password": "envpass-123", "new_password": "short"}).status_code == 400)
check("password changed", c.post("/api/settings", headers=H1, json={"current_password": "envpass-123", "new_password": "brand-new-pass-77"}).json()["password_custom"])
check("old password rejected", c.get("/api/settings", headers=H1).status_code == 401)
H2 = B("brand-new-pass-77"); check("new password works", c.get("/api/settings", headers=H2).status_code == 200)
check("hash stored, not plaintext", "brand-new-pass-77" not in open("/tmp/st_set/settings.json").read())

# ---- brute force throttle
codes = [c.get("/api/settings", headers=B(f"guess{i}")).status_code for i in range(12)]
check("throttle after 10 bad logins", 429 in codes and codes[:9] == [401] * 9, str(codes))
check("even correct pw blocked while throttled", c.get("/api/settings", headers=H2).status_code == 429)
main._fails.clear()
check("recovers after window", c.get("/api/settings", headers=H2).status_code == 200)

# ---- scheduler logic (one tick)
c.post("/api/settings", headers=H2, json={"dm_token": TOKEN, "auto_update": True, "auto_hour": 0})
import types
real_sleep = time.sleep; calls = {"n": 0}
def fake_sleep(s):
    calls["n"] += 1
    if calls["n"] > 1: raise KeyboardInterrupt
main.time.sleep = fake_sleep
try: main._scheduler()
except KeyboardInterrupt: pass
main.time.sleep = real_sleep
jobs = c.get("/api/jobs", headers=H2).json()
check("scheduler started a daily job", any(j["file"] == "domains-monitor dailyupdate" for j in jobs) and c.get("/api/settings", headers=H2).json()["last_auto"])
print("\nALL SETTINGS TESTS PASSED")
