CREATE DATABASE IF NOT EXISTS spf;

-- One row per domain. Sorted by domain, so exact / prefix lookups hit the primary
-- index and answer in milliseconds even with 177M rows.
-- The MATERIALIZED columns are computed automatically at insert time from `spf`.
CREATE TABLE IF NOT EXISTS spf.records
(
    domain   String,
    spf      String CODEC(ZSTD(3)),

    tld      LowCardinality(String) MATERIALIZED extract(domain, '[^.]+$'),

    -- qualifier of the final "all" (or redirect / none)
    policy   LowCardinality(String) MATERIALIZED multiIf(
                 match(spf, '(^|\\s)-all\\s*$'),   '-all',
                 match(spf, '(^|\\s)~all\\s*$'),   '~all',
                 match(spf, '(^|\\s)\\?all\\s*$'), '?all',
                 match(spf, '(^|\\s)\\+?all\\s*$'), '+all',
                 match(spf, 'redirect='),          'redirect',
                 'none'),

    -- include:xxx targets, e.g. ['_spf.google.com', 'sendgrid.net']
    includes Array(LowCardinality(String)) MATERIALIZED
                 extractAll(spf, 'include:([^\\s]+)'),

    -- ip4:/ip6: values, e.g. ['1.2.3.4', '10.0.0.0/8']
    ips      Array(String) MATERIALIZED
                 extractAll(spf, 'ip[46]:([^\\s]+)'),

    -- approximate number of DNS-lookup mechanisms (SPF limit is 10)
    lookups  UInt8 MATERIALIZED toUInt8(least(255, arrayCount(
                 t -> match(t, '^[-+~?]?(include:|exists:|redirect=|ptr($|:)|a($|[:/])|mx($|[:/]))'),
                 splitByWhitespace(spf)))),

    updated  Date DEFAULT today(),

    INDEX idx_includes includes TYPE bloom_filter(0.01) GRANULARITY 2,
    INDEX idx_ips      ips      TYPE bloom_filter(0.01) GRANULARITY 2
)
ENGINE = ReplacingMergeTree(updated)
ORDER BY domain
SETTINGS index_granularity = 8192;
