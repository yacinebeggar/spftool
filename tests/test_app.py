"""Runs the real FastAPI app against an embedded ClickHouse (chdb) holding test data.
Needs: pip install chdb fastapi httpx   and a db built by tests/build_db.py"""
import os, sys, json, time, base64
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
os.environ.update(APP_USER="u", APP_PASS="p")
from chdb import session
import db

S = session.Session(os.environ.get("TEST_DB", "/tmp/chdata/db"))
S.query("USE spf")

def lit(v):
    if isinstance(v, list): return "[" + ",".join("'" + x.replace("\\", "\\\\").replace("'", "\\'") + "'" for x in v) + "]"
    return str(v)

def rows(sql, params):
    from fastapi import HTTPException
    try:
        out = S.query(sql, "JSONCompact", params={k: lit(v) for k, v in params.items()})
    except Exception as e:
        raise HTTPException(400, str(e).splitlines()[0][:300])
    j = json.loads(str(out)); return [c["name"] for c in j["meta"]], j["data"]

def stream(sql, params, fmt):
    yield bytes(S.query(sql, fmt, params={k: lit(v) for k, v in params.items()}).bytes())

db.rows, db.stream = rows, stream
from fastapi.testclient import TestClient
import main
c = TestClient(main.app)
H = {"Authorization": "Basic " + base64.b64encode(b"u:p").decode()}
def get(url, **kw): return c.get(url, headers=H, **kw)
def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name, extra); 
    if not cond: sys.exit(1)

check("no auth -> 401", c.get("/api/stats").status_code == 401)
check("wrong pass -> 401", c.get("/api/stats", headers={"Authorization": "Basic " + base64.b64encode(b"u:x").decode()}).status_code == 401)
check("healthz open", c.get("/healthz").status_code == 200)
check("ui served", "SPF Search" in get("/").text)

r = get("/api/search", params={"dq": "acme10.com", "dmode": "exact"}).json()
check("exact domain", len(r["rows"]) == 1 and r["rows"][0][0] == "acme10.com", f'{r["ms"]}ms {r["rows"][0][1]}')
r = get("/api/search", params={"dq": "acme10.com acme1000010.org nope.zzz", "dmode": "exact"}).json()
check("exact multi (IN)", len(r["rows"]) == 2)
r = get("/api/search", params={"dq": "acme1000", "dmode": "prefix", "limit": 5}).json()
check("prefix + limit", len(r["rows"]) == 5 and all(x[0].startswith("acme1000") for x in r["rows"]), f'{r["ms"]}ms')
r = get("/api/search", params={"dq": ".ma", "dmode": "suffix", "limit": 3}).json()
check("suffix", all(x[0].endswith(".ma") for x in r["rows"]) and r["rows"], f'{r["ms"]}ms')
r = get("/api/search", params={"dq": "shop99", "dmode": "contains", "limit": 3}).json()
check("domain contains", all("shop99" in x[0] for x in r["rows"]) and r["rows"], f'{r["ms"]}ms')
r = get("/api/search", params={"include": "sendgrid.net\nmailgun.org", "limit": 20}).json()
check("include (AND of 2)", r["rows"] and all("include:sendgrid.net" in x[1] and "include:mailgun.org" in x[1] for x in r["rows"]), f'{r["ms"]}ms')
r = get("/api/search", params={"ip": "53.254.218.199"}).json()
check("ip exact", len(r["rows"]) == 1 and "53.254.218.199" in r["rows"][0][1], f'{r["ms"]}ms')
r = get("/api/search", params={"spf_all": "mailgun\nip4:", "spf_not": "sendgrid", "limit": 50}).json()
check("spf contains + NOT", r["rows"] and all("mailgun" in x[1] and "ip4:" in x[1] and "sendgrid" not in x[1] for x in r["rows"]), f'{r["ms"]}ms')
r = get("/api/search", params={"spf_all": "MAILGUN", "limit": 1}).json()
check("case-insensitive needle", len(r["rows"]) == 1)
r = get("/api/search", params={"regex": r"ip4:53\.\d+\.\d+\.\d+ ", "limit": 5}).json()
check("regex", r["rows"] and all("ip4:53." in x[1] for x in r["rows"]), f'{r["ms"]}ms')
check("bad regex -> 400", get("/api/search", params={"regex": "(["}).status_code == 400)
r = get("/api/search", params={"policy": "+all", "tld": "ma", "limit": 5}).json()
check("policy + tld", all(x[2] == "+all" for x in r["rows"]), str(len(r["rows"])))
check("bad policy -> 400", get("/api/search", params={"policy": "x"}).status_code == 400)
r = get("/api/search", params={"min_lookups": 6, "limit": 5}).json()
check("min_lookups", r["rows"] and all(x[3] >= 6 for x in r["rows"]), f'{r["ms"]}ms')
check("bad number -> 400", get("/api/search", params={"min_lookups": "abc"}).status_code == 400)
# SQL injection attempts must be treated as plain text
for evil in ["' OR 1=1 --", "x'; DROP TABLE records; --", "%", "_"]:
    r = get("/api/search", params={"dq": evil, "dmode": "exact"})
    check(f"injection-safe {evil!r}", r.status_code == 200 and r.json()["rows"] == [])
check("table still there", get("/api/count").json()["count"] > 4_000_000)
r1 = get("/api/search", params={"dq": "acme1", "limit": 5, "offset": 0}).json()["rows"]
r2 = get("/api/search", params={"dq": "acme1", "limit": 5, "offset": 5}).json()["rows"]
check("paging", r1 and r2 and r1[-1][0] < r2[0][0])
r = get("/api/count", params={"include": "sendgrid.net"}).json(); check("count include", r["count"] > 0, f'{r["count"]} {r["ms"]}ms')
e = get("/api/export", params={"include": "sendgrid.net", "fmt": "domains", "limit": 1000})
check("export domains", e.status_code == 200 and len(e.text.splitlines()) == 1000 and "attachment" in e.headers["content-disposition"])
e = get("/api/export", params={"tld": "ma", "fmt": "csv", "limit": 10}); check("export csv", e.text.startswith('"domain","policy","lookups","spf"'), e.text.splitlines()[1][:60])
r = c.post("/api/lookup", headers=H, json={"domains": ["https://ACME10.com/path", "acme10.com", "nope.zzz"]}).json()
check("bulk lookup", len(r["rows"]) == 1 and r["missing"] == ["nope.zzz"])
s = get("/api/stats").json(); check("stats", s["rows"] > 4_000_000 and s["policy"], f'rows={s["rows"]}')
t = get("/api/top-includes", params={"n": 3}).json(); check("top includes", len(t["rows"]) == 3, str(t["rows"]))
print("\nALL PASSED")
