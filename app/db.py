"""Thin ClickHouse access layer (HTTP interface via clickhouse-connect)."""
import os
import threading

import clickhouse_connect

_local = threading.local()

SETTINGS = {
    "max_execution_time": 120,      # seconds, a runaway query is killed
    "max_threads": int(os.environ.get("CH_QUERY_THREADS", "0")) or 0,
    "max_memory_usage": int(os.environ.get("CH_QUERY_MEMORY", str(6 * 1024 ** 3))),
}
SETTINGS = {k: v for k, v in SETTINGS.items() if v}


def client():
    """One client per worker thread (clickhouse-connect clients are not safe to share with sessions)."""
    c = getattr(_local, "c", None)
    if c is None:
        c = clickhouse_connect.get_client(
            host=os.environ.get("CH_HOST", "clickhouse"),
            port=int(os.environ.get("CH_PORT", "8123")),
            username=os.environ.get("CH_USER", "spf"),
            password=os.environ.get("CH_PASSWORD", ""),
            database="spf",
            settings=SETTINGS,
            autogenerate_session_id=False,
            compress=True,
        )
        _local.c = c
    return c


def rows(sql: str, params: dict):
    """Run a query, return (column_names, rows). ClickHouse errors become HTTP 400."""
    from fastapi import HTTPException
    try:
        r = client().query(sql, parameters=params)
    except Exception as e:  # DatabaseError, bad regex, timeout ...
        msg = str(e)
        if "TIMEOUT_EXCEEDED" in msg:
            raise HTTPException(408, "query took longer than 120 s - add more filters")
        lines = [l.strip() for l in msg.splitlines() if l.strip()]
        pick = next((l for l in lines if "DB::Exception" in l or l.startswith("Code:")), lines[0] if lines else "query failed")
        raise HTTPException(400, pick[:300])
    return r.column_names, [list(x) for x in r.result_rows]


def stream(sql: str, params: dict, fmt: str):
    """Yield raw bytes of the result in the given ClickHouse format (for big exports)."""
    with client().raw_stream(query=sql, parameters=params, fmt=fmt) as s:
        for chunk in s:
            yield chunk


def command(sql: str, timeout: int = 7200):
    """Long-running statement (bulk INSERT ... SELECT, OPTIMIZE). Own client, no 120 s query limit."""
    c = clickhouse_connect.get_client(
        host=os.environ.get("CH_HOST", "clickhouse"), port=int(os.environ.get("CH_PORT", "8123")),
        username=os.environ.get("CH_USER", "spf"), password=os.environ.get("CH_PASSWORD", ""),
        database="spf", send_receive_timeout=timeout, autogenerate_session_id=False,
        settings={"max_execution_time": 0})
    try:
        return c.command(sql)
    finally:
        c.close()


def insert(columns, data):
    """Insert rows into spf.records (materialized columns are filled in by ClickHouse)."""
    client().insert("records", data, column_names=columns)
