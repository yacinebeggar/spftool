-- Loads every *.txt in data/import into spf.records.
--
-- Layout-agnostic on purpose: for each line it looks for "v=spf1".
--   domain  = first token BEFORE v=spf1   (split on space , ; | tab " :)
--   spf     = everything from v=spf1 up to the end of the TXT value
-- Lines without v=spf1 (other TXT records, DMARC, verification codes ...) are skipped,
-- so a full TXT dump can be fed in as is.
-- TXT values split in chunks ("v=spf1 a" " mx ~all") are re-joined.

INSERT INTO spf.records (domain, spf)
SELECT domain, spf
FROM
(
    SELECT
        lower(extract(substring(line, 1, p - 1), '[^\\s,;|":]+')) AS domain,
        lower(replaceRegexpOne(
                extract(replaceRegexpAll(substring(line, p), '"\\s+"', ''), '^[^"]*'),
                '\\s+$', '')) AS spf
    FROM
    (
        SELECT line, positionCaseInsensitive(line, 'v=spf1') AS p
        FROM file('import/*.txt', 'LineAsString', 'line String')
    )
    WHERE p > 0
)
WHERE domain != '' AND position(domain, '.') > 0
SETTINGS max_insert_threads = 4, max_threads = 4, max_insert_block_size = 1048576, min_insert_block_size_rows = 1048576;
