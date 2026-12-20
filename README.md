# SPF Search

Fast search over hundreds of millions of `domain -> SPF` records (built for ~177M rows).
ClickHouse stores the data (sorted by domain, with indexes on `include:` and `ip4/ip6`),
a small FastAPI app + web UI sits on top. Everything runs in Docker.

## Deploy on the server (116.202.225.20)

Needs Docker + git on the server. Repo is private: clone with a read-only token or deploy key.

    git clone https://github.com/yacinebeggar/spftool /opt/spftool
    cd /opt/spftool && ./scripts/setup.sh

`setup.sh` creates `.env` with random passwords (nothing to edit), picks a free port starting at 8137
(never 8095), builds and starts everything, and prints the URL and the login.
Then do the rest in the browser: **Settings** tab -> paste your domains-monitor token -> **Import full dump**
(or upload a file). Loads run in the background; progress is shown on the same page.

In the web UI you can also: change the login password, switch on an automatic daily update (UTC hour),
upload `.txt` / `.gz` files. Forgot the password? Delete `data/app/settings.json` -> falls back to `APP_PASS` in `.env`.
Optional: `ALLOWED_HOSTS=` in `.env` restricts the app to your own IPs / dynamic-DNS names
(don't rely on ufw: Docker-published ports bypass it). Repeated wrong logins are throttled.

## Updating

    # easiest: Settings tab -> Import daily update (or tick the automatic daily import)
    ./scripts/import.sh dailyupdate          # command-line alternative, or via cron, e.g.  0 5 * * *  cd /opt/spf-search && ./scripts/import.sh dailyupdate

Rows are keyed by domain (ReplacingMergeTree): a re-imported domain replaces its old SPF.
Domains that disappeared from the zone are not removed.

## Importing a file you already have

Drop `.txt` files into `data/import/` and run `./scripts/import.sh file`.
The loader finds `v=spf1` on each line: the first token before it is the domain, the rest is the SPF.
Lines without `v=spf1` are skipped, so a full TXT dump works as is. Tweak `sql/import.sql` if your layout differs.

## Upload data via the API

Same login as the web UI (`-u user:password`). Replace host/port with yours.

    # big file (txt or gzip) - streamed, loaded in the background, any size
    curl -u admin:PASS -X POST --data-binary @dnstxt_full.txt "http://116.202.225.20:8137/api/upload?name=dnstxt_full.txt"
    gzip -c file.txt | curl -u admin:PASS -X POST --data-binary @- "http://116.202.225.20:8137/api/upload?name=file.txt.gz"
    #   -> {"id":"ab12cd34ef56","state":"queued",...}

    # progress of the load (state: queued / loading / merging / done / error, rows_added)
    curl -u admin:PASS http://116.202.225.20:8137/api/upload/ab12cd34ef56

    # small batches as JSON (max 200 000 per call)
    curl -u admin:PASS -X POST -H 'Content-Type: application/json' \
         -d '{"records":[{"domain":"example.com","spf":"v=spf1 include:_spf.google.com ~all"}]}' \
         http://116.202.225.20:8137/api/records

Files use the same line parser as `import.sh` (finds `v=spf1`, first token before it is the domain).
Add `&optimize=true` to `/api/upload` when re-importing domains that already exist, so old rows are merged away.
One bulk load runs at a time; others queue. Job status is kept in memory (lost on app restart).

## What you can search

domain (exact / starts / ends / contains, or paste many), `include:` hosts, `ip4:/ip6:` values,
free text in the SPF (AND / NOT), regex, policy (-all, ~all, ?all, +all, redirect, none), TLD,
DNS-lookup count (SPF's limit is 10). Results page, count, export (domains / CSV), bulk lookup, stats.

## Tests (no Docker needed)

    pip install chdb fastapi httpx clickhouse-connect
    python3 scripts/gen_test_data.py /tmp/big.txt 5000000
    # build a db with sql/schema.sql + sql/import.sql through chdb, then:  python3 tests/test_app.py
