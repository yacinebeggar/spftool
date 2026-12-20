"""Upload API tests (embedded ClickHouse, fresh empty db)."""
import os, sys, json, time, base64, gzip, shutil
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))
for d in ("/tmp/up_db", "/tmp/imp"): shutil.rmtree(d, ignore_errors=True)
os.makedirs("/tmp/imp")
os.environ.update(APP_USER="u", APP_PASS="p", IMPORT_DIR="/tmp/imp", CH_IMPORT_PREFIX="/tmp/imp", SQL_DIR=os.path.join(ROOT, "sql"))
from chdb import session
import db
S = session.Session("/tmp/up_db")
schema = open(os.path.join(ROOT, "sql", "schema.sql")).read()
for stmt in [x for x in schema.split(";") if x.strip()]:
    S.query("\n".join(l for l in stmt.splitlines() if not l.strip().startswith("--")))
S.query("USE spf")
lit = lambda v: ("[" + ",".join("'" + x + "'" for x in v) + "]") if isinstance(v, list) else str(v)
def rows(sql, params):
    out = S.query(sql, "JSONCompact", params={k: lit(v) for k, v in params.items()})
    j = json.loads(str(out)); return [c["name"] for c in j["meta"]], j["data"]
def command(sql, timeout=0): S.query(sql)
def insert(cols, data):
    esc = lambda x: "'" + x.replace("\\", "\\\\").replace("'", "\\'") + "'"
    S.query(f"INSERT INTO records ({','.join(cols)}) VALUES " + ",".join("(" + ",".join(esc(x) for x in r) + ")" for r in data))
db.rows, db.command, db.insert = rows, command, insert
from fastapi.testclient import TestClient
import main
c = TestClient(main.app); H = {"Authorization": "Basic " + base64.b64encode(b"u:p").decode()}
def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name, extra)
    if not cond: sys.exit(1)
def wait(jid):
    for _ in range(100):
        j = c.get(f"/api/upload/{jid}", headers=H).json()
        if j["state"] in ("done", "error"): return j
        time.sleep(0.2)
    raise SystemExit("job timeout")
count = lambda: c.get("/api/count", headers=H).json()["count"]

lines = '\n'.join(['a1.com;"v=spf1 include:sendgrid.net -all"', 'a2.com\tTXT\t"v=spf1 mx ~all"',
                   'a3.com;"google-site-verification=zzz"', 'a4.com,v=spf1 ip4:1.2.3.4 ?all', ''])
check("no auth -> 401", c.post("/api/upload", content=b"x").status_code == 401)
check("empty body -> 400", c.post("/api/upload", headers=H, content=b"").status_code == 400)
check("bad gzip -> 400", c.post("/api/upload?name=x.gz", headers=H, content=b"not gzip at all").status_code == 400)
r = c.post("/api/upload?name=a.txt", headers=H, content=lines.encode()); check("upload txt accepted", r.status_code == 200 and r.json()["bytes"] == len(lines), str(r.json()))
j = wait(r.json()["id"]); check("txt job done, 3 rows (non-SPF skipped)", j["state"] == "done" and j["rows_added"] == 3, str(j))
check("tmp file removed", os.listdir("/tmp/imp") == [])
check("searchable", count() == 3 and c.get("/api/search", headers=H, params={"include": "sendgrid.net"}).json()["rows"][0][0] == "a1.com")
more = '\n'.join(f'g{i}.net;"v=spf1 a -all"' for i in range(5000)) + '\n'
r = c.post("/api/upload?name=b.txt.gz", headers=H, content=gzip.compress(more.encode()))
j = wait(r.json()["id"]); check("gzip upload 5000 rows", j["state"] == "done" and j["rows_added"] == 5000 and j["bytes"] == len(more), str(j))
r = c.post("/api/upload", headers={**H, "Content-Encoding": "gzip"}, content=gzip.compress(b'h1.org v=spf1 -all\n'))
j = wait(r.json()["id"]); check("gzip via Content-Encoding", j["state"] == "done" and j["rows_added"] == 1, str(j))
check("total 5004", count() == 5004)
check("unknown job -> 404", c.get("/api/upload/nope", headers=H).status_code == 404)
r = c.post("/api/records", headers=H, json={"records": [{"domain": "J1.com", "spf": "V=SPF1 include:x.com ~all"}, {"domain": "bad", "spf": "v=spf1"}, {"domain": "j2.com", "spf": "hello"}]})
check("json records (1 ok, 2 skipped)", r.json() == {"inserted": 1, "skipped": 2}, str(r.json()))
check("json record normalised", c.get("/api/search", headers=H, params={"dq": "j1.com", "dmode": "exact"}).json()["rows"][0][1] == "v=spf1 include:x.com ~all")
check("stats cache cleared", c.get("/api/stats", headers=H).json()["rows"] == 5005)
print("\nALL UPLOAD TESTS PASSED")
