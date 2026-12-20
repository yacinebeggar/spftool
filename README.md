# SPF Search

Fast search over hundreds of millions of `domain -> SPF` records (built for ~177M rows).
ClickHouse stores the data (sorted by domain, with indexes on `include:` and `ip4/ip6`),
a small FastAPI app + web UI sits on top. Everything runs in Docker.

## Deploy on the server (116.202.225.20)

    scp spf-search.tar.gz root@116.202.225.20:/opt/ && ssh root@116.202.225.20
    cd /opt && tar xzf spf-search.tar.gz && cd spf-search
    cp .env.example .env && nano .env        # set APP_PASS, CH_PASSWORD, DM_TOKEN (APP_PORT defaults to 8137)
    ss -ltn | grep :8137                     # must print nothing; if the port is taken pick another in .env
    docker compose up -d --build
    ./scripts/import.sh full                 # download + load (long; run inside screen/tmux)

Open `http://116.202.225.20:<APP_PORT>` and log in with APP_USER / APP_PASS.
Optional: `ALLOWED_HOSTS=` in `.env` restricts the app to your own IPs / dynamic-DNS names.
(Don't rely on ufw for this: Docker-published ports bypass it.)

## Updating

    ./scripts/import.sh dailyupdate          # or via cron, e.g.  0 5 * * *  cd /opt/spf-search && ./scripts/import.sh dailyupdate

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
