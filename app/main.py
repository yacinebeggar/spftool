"""SPF Search - fast search over hundreds of millions of (domain, SPF) records.

FastAPI + ClickHouse. All SQL is parameterised (never string-formatted with user input).
"""
import asyncio
import datetime
import hashlib
import hmac
import json
import uuid
import zipfile
import zlib
import ipaddress
import os
import re
import socket
import threading
import time
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel

import db
import httpx
import settings

APP_USER = os.environ.get("APP_USER", "admin")
APP_PASS = os.environ.get("APP_PASS", "")
ALLOWED = [h.strip() for h in os.environ.get("ALLOWED_HOSTS", "").split(",") if h.strip()]
MAX_LIMIT = 10_000
EXPORT_MAX = int(os.environ.get("EXPORT_MAX", "2000000"))
STATIC = Path(__file__).parent / "static"

if not APP_PASS:
    raise SystemExit("APP_PASS is empty - set a password in .env before starting.")

app = FastAPI(title="SPF Search", docs_url=None, redoc_url=None, openapi_url=None)


# --------------------------------------------------------------------------- access control
_allow_cache = {"t": 0.0, "ips": set()}
_allow_lock = threading.Lock()


def _allowed_ips() -> set:
    """ALLOWED_HOSTS may hold IPs, CIDRs or hostnames (e.g. dynamic DNS names); re-resolved every 60 s."""
    with _allow_lock:
        if time.time() - _allow_cache["t"] > 60:
            nets = set()
            for h in ALLOWED:
                try:
                    nets.add(ipaddress.ip_network(h, strict=False))
                    continue
                except ValueError:
                    pass
                try:
                    for info in socket.getaddrinfo(h, None):
                        nets.add(ipaddress.ip_network(info[4][0]))
                except OSError:
                    pass
            _allow_cache.update(t=time.time(), ips=nets)
        return _allow_cache["ips"]


_ok_cache: dict = {}     # sha256(user:pass) -> expiry  (scrypt is slow, don't redo it on every request)
_fails: dict = {}        # ip -> [failures, window start]


def _verify(user: str, pw: str) -> bool:
    if not hmac.compare_digest(user.encode(), APP_USER.encode()):
        return False
    key = hashlib.sha256(f"{user}:{pw}".encode()).hexdigest()
    now = time.time()
    if _ok_cache.get(key, 0) > now:
        return True
    stored = settings.load().get("password_hash")          # password changed from the web UI wins over .env
    ok = settings.check_pw(pw, stored) if stored else hmac.compare_digest(pw.encode(), APP_PASS.encode())
    if ok:
        _ok_cache[key] = now + 300
    return ok


@app.middleware("http")
async def guard(request: Request, call_next):
    if request.url.path == "/healthz":
        return JSONResponse({"ok": True})
    ip = request.client.host
    if ALLOWED:
        nets = await asyncio.get_running_loop().run_in_executor(None, _allowed_ips)
        if not any(ipaddress.ip_address(ip) in n for n in nets):
            return JSONResponse({"detail": "forbidden"}, status_code=403)
    f = _fails.get(ip)
    if f and f[0] >= 10 and time.time() - f[1] < 60:       # brute-force throttle
        return JSONResponse({"detail": "too many failed logins, wait a minute"}, status_code=429)
    auth = request.headers.get("authorization", "")
    ok = False
    if auth.lower().startswith("basic "):
        try:
            import base64
            user, _, pw = base64.b64decode(auth[6:]).decode().partition(":")
            ok = await asyncio.get_running_loop().run_in_executor(None, _verify, user, pw)
        except Exception:
            ok = False
    if not ok:
        if auth:
            f = _fails.get(ip)
            if not f or time.time() - f[1] >= 60:
                f = _fails[ip] = [0, time.time()]
            f[0] += 1
        return JSONResponse({"detail": "unauthorized"}, status_code=401,
                            headers={"WWW-Authenticate": 'Basic realm="SPF Search"'})
    _fails.pop(ip, None)
    return await call_next(request)


# --------------------------------------------------------------------------- filters -> SQL
POLICIES = {"-all", "~all", "?all", "+all", "redirect", "none"}


def _lines(s: str):
    return [x.strip().lower() for x in re.split(r"[\n\r]+", s or "") if x.strip()]


def _like_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _clean_domain(s: str) -> str:
    s = s.strip().lower()
    s = re.sub(r"^[a-z]+://", "", s)
    return s.split("/")[0].strip(".")


class Filters:
    """Query-string filters shared by search / count / export."""

    def __init__(self, request: Request):
        g = request.query_params.get
        self.dq = g("dq", "")
        self.dmode = g("dmode", "prefix")
        self.spf_all = g("spf_all", "")
        self.spf_not = g("spf_not", "")
        self.regex = g("regex", "")
        self.include = g("include", "")
        self.ip = g("ip", "")
        self.policy = g("policy", "")
        self.tld = g("tld", "")
        self.min_lookups = g("min_lookups", "")
        self.max_lookups = g("max_lookups", "")

    def build(self):
        conds, p = [], {}
        # --- domain
        if self.dq.strip():
            if self.dmode == "exact":
                ds = [_clean_domain(x) for x in re.split(r"[\s,;]+", self.dq) if x.strip()]
                if len(ds) > 20000:
                    raise HTTPException(400, "max 20000 domains per exact search")
                if len(ds) == 1:
                    conds.append("domain = {d:String}")
                    p["d"] = ds[0]
                else:
                    conds.append("domain IN {ds:Array(String)}")
                    p["ds"] = ds
            else:
                q = _clean_domain(self.dq)
                if self.dmode == "prefix":
                    conds.append("domain LIKE {d:String}")
                    p["d"] = _like_escape(q) + "%"
                elif self.dmode == "suffix":
                    conds.append("endsWith(domain, {d:String})")
                    p["d"] = q
                elif self.dmode == "contains":
                    conds.append("position(domain, {d:String}) > 0")
                    p["d"] = q
                else:
                    raise HTTPException(400, "bad dmode")
        # --- spf text (stored lower-case, so lower-case the needles)
        for i, t in enumerate(_lines(self.spf_all)[:20]):
            conds.append(f"position(spf, {{sa{i}:String}}) > 0")
            p[f"sa{i}"] = t
        for i, t in enumerate(_lines(self.spf_not)[:20]):
            conds.append(f"position(spf, {{sn{i}:String}}) = 0")
            p[f"sn{i}"] = t
        if self.regex.strip():
            conds.append("match(spf, {re:String})")
            p["re"] = self.regex.strip()
        # --- structured (indexed) columns
        inc = _lines(self.include)[:20]
        if inc:
            conds.append("hasAll(includes, {inc:Array(String)})")
            p["inc"] = inc
        ips = _lines(self.ip)[:20]
        if ips:
            conds.append("hasAll(ips, {ips:Array(String)})")
            p["ips"] = ips
        if self.policy:
            pol = self.policy if self.policy in POLICIES else None
            if pol is None:
                raise HTTPException(400, "bad policy")
            conds.append("policy = {pol:String}")
            p["pol"] = pol
        if self.tld.strip():
            conds.append("tld = {tld:String}")
            p["tld"] = self.tld.strip().lower().lstrip(".")
        for name, col, op in (("min_lookups", "lookups", ">="), ("max_lookups", "lookups", "<=")):
            v = getattr(self, name)
            if v.strip():
                try:
                    p[name] = int(v)
                except ValueError:
                    raise HTTPException(400, f"{name} must be a number")
                conds.append(f"lookups {op} {{{name}:UInt32}}")
        return (" AND ".join(conds) or "1"), p


# --------------------------------------------------------------------------- endpoints
@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/search")
def search(request: Request, f: Filters = Depends(), limit: int = 100, offset: int = 0):
    limit = max(1, min(limit, MAX_LIMIT))
    offset = max(0, offset)
    where, p = f.build()
    sql = (f"SELECT domain, spf, policy, lookups FROM records WHERE {where} "
           f"ORDER BY domain LIMIT {limit} OFFSET {offset}")
    t = time.time()
    cols, rows = db.rows(sql, p)
    return {"columns": cols, "rows": rows, "ms": int((time.time() - t) * 1000),
            "limit": limit, "offset": offset}


_count_slots = threading.Semaphore(3)      # at most 3 full-table counts at once


@app.get("/api/count")
def count(request: Request, f: Filters = Depends()):
    where, p = f.build()
    t = time.time()

    def compute():
        with _count_slots:
            _, rows = db.rows(f"SELECT count() FROM records WHERE {where}", p)
        return rows[0][0]
    n = _cached("count:" + where + json.dumps(p, sort_keys=True), 300, compute)
    return {"count": n, "ms": int((time.time() - t) * 1000)}


@app.get("/api/export")
def export(request: Request, f: Filters = Depends(), fmt: str = "domains", limit: int = 100_000):
    limit = max(1, min(limit, EXPORT_MAX))
    where, p = f.build()
    if fmt == "domains":
        sql, ch_fmt, ext = f"SELECT domain FROM records WHERE {where} ORDER BY domain LIMIT {limit}", "TSVRaw", "txt"
    elif fmt == "csv":
        sql, ch_fmt, ext = (f"SELECT domain, policy, lookups, spf FROM records WHERE {where} "
                            f"ORDER BY domain LIMIT {limit}"), "CSVWithNames", "csv"
    elif fmt == "tsv":
        sql, ch_fmt, ext = (f"SELECT domain, spf FROM records WHERE {where} "
                            f"ORDER BY domain LIMIT {limit}"), "TSVRaw", "tsv"
    else:
        raise HTTPException(400, "fmt must be domains, csv or tsv")
    name = f"spf_export_{int(time.time())}.{ext}"
    return StreamingResponse(db.stream(sql, p, ch_fmt), media_type="text/plain; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


class Bulk(BaseModel):
    domains: list[str]


@app.post("/api/lookup")
def lookup(body: Bulk):
    ds = list(dict.fromkeys(_clean_domain(d) for d in body.domains if d.strip()))
    if not ds:
        raise HTTPException(400, "no domains")
    if len(ds) > 20000:
        raise HTTPException(400, "max 20000 domains per lookup")
    t = time.time()
    _, rows = db.rows("SELECT domain, spf, policy, lookups FROM records WHERE domain IN {ds:Array(String)} "
                      "ORDER BY domain", {"ds": ds})
    found = {r[0] for r in rows}
    return {"rows": rows, "missing": [d for d in ds if d not in found], "ms": int((time.time() - t) * 1000)}


# ---- stats (cached; they scan the whole table)
_cache: dict = {}
_cache_lock = threading.Lock()


def _cached(key, ttl, fn):
    with _cache_lock:
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
    val = fn()
    with _cache_lock:
        if len(_cache) > 500:                       # keep memory bounded: drop the oldest quarter
            for k, _ in sorted(_cache.items(), key=lambda kv: kv[1][0])[:125]:
                del _cache[k]
        _cache[key] = (time.time(), val)
    return val


@app.get("/api/stats")
def stats():
    def compute():
        _, r = db.rows("SELECT sum(rows), sum(bytes_on_disk) FROM system.parts "
                       "WHERE database = 'spf' AND table = 'records' AND active", {})
        _, pol = db.rows("SELECT policy, count() FROM records GROUP BY policy ORDER BY 2 DESC", {})
        _, tl = db.rows("SELECT tld, count() FROM records GROUP BY tld ORDER BY 2 DESC LIMIT 15", {})
        return {"rows": int(r[0][0] or 0), "bytes": int(r[0][1] or 0), "policy": pol, "tld": tl}
    return _cached("stats", 600, compute)


@app.get("/api/top-includes")
def top_includes(n: int = 50):
    n = max(1, min(n, 200))

    def compute():
        _, r = db.rows(f"SELECT arrayJoin(includes) AS inc, count() AS c FROM records "
                       f"GROUP BY inc ORDER BY c DESC LIMIT {n}", {})
        return {"rows": r}
    return _cached(f"top{n}", 3600, compute)


# --------------------------------------------------------------------------- data upload API
IMPORT_DIR = Path(os.environ.get("IMPORT_DIR", "/import"))            # shared folder (app writes, ClickHouse reads)
CH_IMPORT_PREFIX = os.environ.get("CH_IMPORT_PREFIX", "import")       # same folder as ClickHouse's file() sees it
SQL_DIR = Path(os.environ.get("SQL_DIR", Path(__file__).parent / "sql"))
JOBS: dict = {}
_import_lock = threading.Lock()                                       # one bulk load at a time


def ensure_schema():
    """Create the database/table if missing (idempotent). Runs at startup and before every load."""
    text = "\n".join(l for l in (SQL_DIR / "schema.sql").read_text().splitlines() if not l.strip().startswith("--"))
    for stmt in [x.strip() for x in text.split(";") if x.strip()]:
        db.command(stmt)


def _err(e: Exception) -> str:
    """Most useful single line of an exception (ClickHouse buries the real reason below the first line)."""
    lines = [l.strip() for l in str(e).splitlines() if l.strip()]
    pick = next((l for l in lines if "DB::Exception" in l or l.startswith("Code:")), lines[0] if lines else "failed")
    return pick[:400]


def _import_sql(filename: str) -> str:
    """Reuse sql/import.sql (same parser as scripts/import.sh) for a single uploaded file."""
    sql = "\n".join(l for l in (SQL_DIR / "import.sql").read_text().splitlines() if not l.strip().startswith("--"))
    sql = sql.strip().rstrip(";")
    return sql.replace("'import/*.txt'", f"'{CH_IMPORT_PREFIX}/{filename}'")


def _parts_rows() -> int:
    _, r = db.rows("SELECT sum(rows) FROM system.parts WHERE database = 'spf' AND table = 'records' AND active", {})
    return int(r[0][0] or 0)


def _run_job(job_id: str, path: Path, optimize: bool):
    job = JOBS[job_id]
    try:
        with _import_lock:
            job["state"] = "loading"
            ensure_schema()
            before = _parts_rows()
            db.command(_import_sql(path.name))
            job["rows_added"] = _parts_rows() - before        # before merging duplicates of re-imported domains
            if optimize:
                job["state"] = "merging"
                db.command("OPTIMIZE TABLE records FINAL")
        job["state"] = "done"
    except Exception as e:
        job["state"], job["error"] = "error", _err(e)
    finally:
        job["finished"] = int(time.time())
        path.unlink(missing_ok=True)
        _cache.clear()                                         # stats are stale now


@app.post("/api/upload")
async def upload(request: Request, name: str = "upload.txt", optimize: bool = False):
    """Stream a file of TXT/SPF lines (plain, or gzip with ?name=x.gz or Content-Encoding: gzip).
    Returns a job id right away; the load runs in the background - poll GET /api/upload/{id}."""
    gz = name.lower().endswith(".gz") or request.headers.get("content-encoding", "").lower() == "gzip"
    IMPORT_DIR.mkdir(parents=True, exist_ok=True)
    job_id = uuid.uuid4().hex[:12]
    path = IMPORT_DIR / f"upload_{job_id}.txt"
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS) if gz else None
    size = 0
    try:
        with open(path, "wb") as f:
            async for chunk in request.stream():
                if dec:
                    chunk = dec.decompress(chunk)
                size += len(chunk)
                f.write(chunk)
            if dec:
                f.write(dec.flush())
    except zlib.error:
        path.unlink(missing_ok=True)
        raise HTTPException(400, "not a valid gzip stream")
    except Exception:
        path.unlink(missing_ok=True)
        raise
    if size == 0:
        path.unlink(missing_ok=True)
        raise HTTPException(400, "empty body - send the file as the request body (curl --data-binary @file)")
    JOBS[job_id] = {"id": job_id, "state": "queued", "file": name, "bytes": size, "started": int(time.time())}
    threading.Thread(target=_run_job, args=(job_id, path, optimize), daemon=True).start()
    return JOBS[job_id]


@app.get("/api/upload/{job_id}")
def upload_status(job_id: str):
    if job_id not in JOBS:
        raise HTTPException(404, "unknown job (jobs are forgotten when the app restarts)")
    return JOBS[job_id]


class Records(BaseModel):
    records: list[dict]          # [{"domain": "example.com", "spf": "v=spf1 ... ~all"}, ...]


@app.post("/api/records")
def add_records(body: Records):
    """Small batches as JSON (max 200 000 per call). For big files use /api/upload."""
    if len(body.records) > 200_000:
        raise HTTPException(400, "max 200000 records per call - use /api/upload for bigger loads")
    data, skipped = [], 0
    for r in body.records:
        d, s = str(r.get("domain", "")).strip().lower(), str(r.get("spf", "")).strip().lower()
        if "." in d and s.startswith("v=spf1"):
            data.append([d, s])
        else:
            skipped += 1
    if data:
        db.insert(["domain", "spf"], data)
        _cache.clear()
    return {"inserted": len(data), "skipped": skipped}


# --------------------------------------------------------------------------- settings, domains-monitor import
DM_BASE = os.environ.get("DM_BASE", "https://domains-monitor.com/api/v1")
DM_MODES = {"full", "dailyupdate", "weeklyupdate"}


def _public_settings() -> dict:
    s = settings.load()
    tok = s.get("dm_token", "")
    return {"dm_token_set": bool(tok), "dm_token_hint": ("\u2022" * 6 + tok[-4:]) if tok else "",
            "password_custom": bool(s.get("password_hash")), "auto_update": bool(s.get("auto_update")),
            "auto_hour": int(s.get("auto_hour", 5)), "last_auto": s.get("last_auto")}


class SettingsIn(BaseModel):
    dm_token: str | None = None
    current_password: str | None = None
    new_password: str | None = None
    auto_update: bool | None = None
    auto_hour: int | None = None


@app.get("/api/settings")
def get_settings():
    return _public_settings()


@app.post("/api/settings")
def set_settings(body: SettingsIn):
    if body.dm_token is not None:
        tok = body.dm_token.strip()
        if tok and not re.fullmatch(r"[\w.\-]{6,200}", tok):
            raise HTTPException(400, "token looks wrong (letters, digits, - _ . only)")
        settings.save(dm_token=tok)
    if body.new_password is not None:
        if not _verify(APP_USER, body.current_password or ""):
            raise HTTPException(403, "current password is wrong")
        if len(body.new_password) < 10:
            raise HTTPException(400, "new password must be at least 10 characters")
        settings.save(password_hash=settings.hash_pw(body.new_password))
        _ok_cache.clear()
    if body.auto_update is not None:
        if body.auto_update and not settings.load().get("dm_token"):
            raise HTTPException(400, "save the domains-monitor token first")
        settings.save(auto_update=body.auto_update)
    if body.auto_hour is not None:
        if not 0 <= body.auto_hour <= 23:
            raise HTTPException(400, "hour must be 0-23 (UTC)")
        settings.save(auto_hour=body.auto_hour)
    return _public_settings()


def _scrub(text: str, token: str) -> str:
    return text.replace(token, "***") if token else text


def _run_dm_job(job_id: str, mode: str):
    job = JOBS[job_id]
    token = settings.load().get("dm_token", "")
    prefix = f"dm_{job_id}"
    zpath = IMPORT_DIR / f"dm_{mode}.zip"          # fixed name: a failed load can be retried without downloading again
    part = IMPORT_DIR / f"dm_{mode}.zip.part"
    ok = False
    try:
        with _import_lock:
            IMPORT_DIR.mkdir(parents=True, exist_ok=True)
            ensure_schema()                         # fail early, before a multi-GB download
            reuse = zpath.exists() and time.time() - zpath.stat().st_mtime < 86400 and zipfile.is_zipfile(zpath)
            if reuse:
                job["bytes"] = zpath.stat().st_size
                job["note"] = "reusing the file downloaded earlier"
            else:
                job["state"] = "downloading"
                url = f"{DM_BASE}/{token}/dnstxt/{mode}/list/zip/"
                with httpx.stream("GET", url, follow_redirects=True, timeout=httpx.Timeout(30, read=900)) as r:
                    if r.status_code != 200:
                        raise RuntimeError(f"domains-monitor answered HTTP {r.status_code}")
                    with open(part, "wb") as f:
                        for chunk in r.iter_bytes(1 << 20):
                            f.write(chunk)
                            job["bytes"] += len(chunk)
                if not zipfile.is_zipfile(part):
                    raise RuntimeError("not a zip file - the API said: " + part.read_bytes()[:300].decode("utf-8", "replace"))
                part.replace(zpath)
            job["state"] = "extracting"
            with zipfile.ZipFile(zpath) as z:
                for i, m in enumerate(m for m in z.infolist() if not m.is_dir()):
                    with z.open(m) as src, open(IMPORT_DIR / f"{prefix}_{i}.txt", "wb") as dst:
                        while chunk := src.read(1 << 20):
                            dst.write(chunk)
            job["state"] = "loading"
            before = _parts_rows()
            db.command(_import_sql(f"{prefix}_*.txt"))
            job["rows_added"] = _parts_rows() - before
            if before > 0:
                job["state"] = "merging"
                db.command("OPTIMIZE TABLE records FINAL")
            ok = True
        job["state"] = "done"
    except Exception as e:
        job["state"], job["error"] = "error", _scrub(_err(e), token)
        if zpath.exists():
            job["error"] += " (downloaded file kept - click Import again to retry without downloading)"
    finally:
        job["finished"] = int(time.time())
        part.unlink(missing_ok=True)
        if ok:
            zpath.unlink(missing_ok=True)
        for f in IMPORT_DIR.glob(f"{prefix}_*.txt"):
            f.unlink(missing_ok=True)
        _cache.clear()


def _start_dm_job(mode: str) -> dict:
    job_id = uuid.uuid4().hex[:12]
    JOBS[job_id] = {"id": job_id, "state": "queued", "file": f"domains-monitor {mode}", "bytes": 0,
                    "started": int(time.time())}
    threading.Thread(target=_run_dm_job, args=(job_id, mode), daemon=True).start()
    return JOBS[job_id]


class DmImport(BaseModel):
    mode: str = "full"


@app.post("/api/dm/import")
def dm_import(body: DmImport):
    if body.mode not in DM_MODES:
        raise HTTPException(400, "mode must be one of " + ", ".join(sorted(DM_MODES)))
    if not settings.load().get("dm_token"):
        raise HTTPException(400, "save your domains-monitor token in Settings first")
    return _start_dm_job(body.mode)


@app.get("/api/jobs")
def list_jobs():
    return sorted(JOBS.values(), key=lambda j: j["started"], reverse=True)[:10]


def _scheduler():
    """Optional automatic daily update (UTC hour from settings)."""
    while True:
        time.sleep(60)
        try:
            s = settings.load()
            if s.get("auto_update") and s.get("dm_token"):
                now = datetime.datetime.now(datetime.timezone.utc)
                today = now.date().isoformat()
                if now.hour >= int(s.get("auto_hour", 5)) and s.get("last_auto") != today:
                    settings.save(last_auto=today)
                    _start_dm_job("dailyupdate")
        except Exception:
            pass


def _init_schema():
    for _ in range(60):
        try:
            ensure_schema()
            return
        except Exception:
            time.sleep(5)


@app.on_event("startup")
def _start_background():
    threading.Thread(target=_init_schema, daemon=True).start()
    threading.Thread(target=_scheduler, daemon=True).start()
