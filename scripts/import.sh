#!/usr/bin/env bash
# Download a TXT-records dump from domains-monitor.com and load it into ClickHouse.
#   ./scripts/import.sh full          first load (all domains)
#   ./scripts/import.sh dailyupdate   incremental update (new/changed domains)
#   ./scripts/import.sh file          load whatever .txt files you already put in data/import/
# KEEP=1 keeps the downloaded files afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; source .env; set +a
# token can also come from the web UI (Settings tab)
[ -n "${DM_TOKEN:-}" ] || DM_TOKEN=$(sed -n 's/.*"dm_token": *"\([^"]*\)".*/\1/p' data/app/settings.json 2>/dev/null || true)
MODE="${1:-full}"
CH() { docker compose exec -T clickhouse clickhouse-client --user spf --password "$CH_PASSWORD" "$@"; }

docker compose up -d clickhouse >/dev/null
until docker compose exec -T clickhouse wget -q --spider http://localhost:8123/ping 2>/dev/null; do sleep 2; done
CH --multiquery < sql/schema.sql
before=$(CH --query "SELECT count() FROM spf.records")

mkdir -p data/import
if [ "$MODE" != "file" ]; then
  [ -n "${DM_TOKEN:-}" ] && [ "$DM_TOKEN" != "your-api-token" ] || { echo "Set the token in the web UI (Settings) or DM_TOKEN in .env"; exit 1; }
  echo ">> downloading dnstxt/$MODE (this can be many GB) ..."
  curl -fL --retry 5 --retry-delay 10 -C - -o "data/import/dnstxt_$MODE.zip" \
       "https://domains-monitor.com/api/v1/${DM_TOKEN}/dnstxt/${MODE}/list/zip/"
  if unzip -tq "data/import/dnstxt_$MODE.zip" >/dev/null 2>&1; then
    unzip -oj "data/import/dnstxt_$MODE.zip" -d data/import/ >/dev/null
    rm -f "data/import/dnstxt_$MODE.zip"
  else
    echo "!! download is not a zip - the API said:"; head -c 600 "data/import/dnstxt_$MODE.zip"; echo; exit 1
  fi
fi

f=$(find data/import -type f | head -1)
[ -n "$f" ] || { echo "no files in data/import"; exit 1; }
echo ">> file layout check ($f):"; head -n 3 "$f" | cut -c1-200
echo ">> loading ..."
time CH --multiquery < sql/import.sql

after=$(CH --query "SELECT count() FROM spf.records")
echo ">> rows before: $before   after: $after"
[ "$after" -gt "$before" ] || { echo "!! nothing was loaded - the line layout was not recognised (no 'v=spf1' found). Files kept in data/import for inspection."; exit 1; }

if [ "$before" -gt 0 ]; then
  echo ">> merging updated rows ..."; CH --query "OPTIMIZE TABLE spf.records FINAL"
fi
[ "${KEEP:-0}" = "1" ] || { find data/import -type f -delete; echo ">> raw files deleted (KEEP=1 to keep them)"; }
CH --query "SELECT formatReadableQuantity(count()) AS rows, formatReadableSize(sum(bytes_on_disk)) AS on_disk FROM system.parts WHERE database='spf' AND table='records' AND active" --format Vertical
