-- Request log database (notes/ai/2026_12_03_request_log.md). Applied once by
-- init.sh into the database "reqlog"; the roles reqlog_writer (popcache) and
-- reqlog_reader (Grafana, agents, the operator's queries) exist by then.
-- Everything except node and timings is attacker-controlled data.

CREATE SCHEMA IF NOT EXISTS reqlog;

CREATE TABLE IF NOT EXISTS reqlog.requests (
    id             text PRIMARY KEY,
    ts             timestamptz NOT NULL,
    node           text NOT NULL,
    src_ip         inet,
    src_port       integer,
    geo_asn        bigint,
    geo_org        text,
    geo_country    text,
    geo_city       text,
    proto          text,
    tls_sni        text,
    tls_alpn       text,
    tls_version    text,
    local_addr     text,
    method         text,
    host           text,
    path           text,
    query          text,
    headers        jsonb,
    body           bytea,
    body_truncated boolean NOT NULL DEFAULT false,
    status         integer,
    handler        text,
    resp_bytes     bigint,
    duration_ms    double precision
);

CREATE INDEX IF NOT EXISTS requests_ts ON reqlog.requests (ts);
CREATE INDEX IF NOT EXISTS requests_src_ts ON reqlog.requests (src_ip, ts);
CREATE INDEX IF NOT EXISTS requests_path ON reqlog.requests (path);

-- Retention: popcache's writer may delete only records older than keep_days.
CREATE OR REPLACE FUNCTION reqlog.prune(keep_days integer) RETURNS bigint
    LANGUAGE sql SECURITY DEFINER SET search_path = reqlog, pg_temp AS $$
    WITH gone AS (
        DELETE FROM reqlog.requests WHERE ts < now() - make_interval(days => greatest(keep_days, 1))
        RETURNING 1
    ) SELECT count(*) FROM gone
$$;
REVOKE ALL ON FUNCTION reqlog.prune(integer) FROM PUBLIC;

GRANT USAGE ON SCHEMA reqlog TO reqlog_writer, reqlog_reader;
GRANT INSERT ON reqlog.requests TO reqlog_writer;
-- ON CONFLICT (id) needs SELECT on the conflict column; id only, so the writer
-- still cannot read what was recorded.
GRANT SELECT (id) ON reqlog.requests TO reqlog_writer;
GRANT EXECUTE ON FUNCTION reqlog.prune(integer) TO reqlog_writer;
GRANT SELECT ON reqlog.requests TO reqlog_reader;
