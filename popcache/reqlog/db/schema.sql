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

-- Added 2026-12-03 with connection records (safe to re-apply: every statement here
-- is idempotent, so a live database is migrated by running this file again).
ALTER TABLE reqlog.requests ADD COLUMN IF NOT EXISTS conn_id text;

-- One row per TCP or QUIC connection, including the ones that never got to a
-- request (failed TLS handshake, nothing sent, not HTTP).
CREATE TABLE IF NOT EXISTS reqlog.connections (
    id                text PRIMARY KEY,
    ts                timestamptz NOT NULL,
    node              text NOT NULL,
    src_ip            inet,
    src_port          integer,
    local_addr        text,
    transport         text,          -- tcp | quic
    tls               boolean,
    handshake_ok      boolean,
    handshake_err     text,
    version           text,          -- negotiated TLS version
    alpn              text,          -- negotiated protocol
    close_reason      text,
    requests          integer,
    duration_ms       double precision,
    hello_sni         text,
    hello_fingerprint text,          -- groups clients offering the same sets
    hello             jsonb          -- the whole ClientHello as offered
);
-- first_bytes: what the client sent first, raw from the TCP socket (below TLS), up
-- to 4096 bytes — a probe that is not HTTP (net/http answers those itself, so no
-- request row), plaintext sent to the TLS port, the raw ClientHello, a request's
-- headers in their original order. NULL = not captured (QUIC, older rows); empty =
-- nothing was sent. first_bytes_truncated: the client sent more than was kept.
-- Attacker-controlled bytes: show them escaped or as hex. Added 2026-12-03.
ALTER TABLE reqlog.connections ADD COLUMN IF NOT EXISTS first_bytes bytea;
ALTER TABLE reqlog.connections ADD COLUMN IF NOT EXISTS first_bytes_truncated boolean;
-- tls_first_bytes: what the client sent inside TLS, decrypted (TLS 1.2 and 1.3;
-- popcache keeps the session secrets in memory only, to read the captured
-- records when the connection ends), up to 4096 bytes — a probe sent after the
-- handshake, a request, the HTTP/2 preface. NULL = not decrypted (not TLS, the
-- handshake did not complete, older rows); empty = nothing sent. Added 2026-12-03.
ALTER TABLE reqlog.connections ADD COLUMN IF NOT EXISTS tls_first_bytes bytea;
ALTER TABLE reqlog.connections ADD COLUMN IF NOT EXISTS tls_first_bytes_truncated boolean;
-- quic*: what the client's QUIC Initials said, read from the datagrams before
-- the QUIC stack (popcache/reqlog/quicinitial.go) — the facts that tell probing
-- tools apart. quic_version: the long header's version as sent (1 = v1,
-- 1798521807 = 0x6b3343cf = v2; (quic_version & x'0f0f0f0f'::bigint) =
-- x'0a0a0a0a'::bigint is a reserved greasing version). quic_dcid_len /
-- quic_scid_len: the first Initial's connection ID lengths. quic_tp_fingerprint:
-- groups clients by their transport parameters (ids and the values of RFC
-- 9000's numeric limits). quic: all of it as JSON — dcid/scid, token_len,
-- datagram_len, packets, frames, transport_params (id, raw value in hex, in the
-- order sent: duplicates and malformed ones included), err (what could not be
-- read), connection (false: the QUIC stack refused the Initial and made no
-- connection — unsupported version, too short, ...; such a row has
-- handshake_ok false and handshake_err "no QUIC connection: <why>"). NULL = TCP,
-- or a row from before these columns. Added 2026-12-19.
ALTER TABLE reqlog.connections ADD COLUMN IF NOT EXISTS quic_version bigint;
ALTER TABLE reqlog.connections ADD COLUMN IF NOT EXISTS quic_dcid_len smallint;
ALTER TABLE reqlog.connections ADD COLUMN IF NOT EXISTS quic_scid_len smallint;
ALTER TABLE reqlog.connections ADD COLUMN IF NOT EXISTS quic_tp_fingerprint text;
ALTER TABLE reqlog.connections ADD COLUMN IF NOT EXISTS quic jsonb;
-- popcache's writer looks the columns up (pg_attribute) and, while they are
-- missing, inserts connection rows without them, so applying this file may
-- come after the deploy (it checks again every few minutes; no restart).
-- CONCURRENTLY: built on a live table without blocking popcache's inserts; it
-- first waits for the transactions already open in the database (a long
-- Grafana or agent query) to end. It cannot run inside a transaction block:
-- apply the file with plain psql -f (as init.sh does), not -1 /
-- --single-transaction, nor as one multi-statement string (psql -c, a single
-- Exec). A build that fails leaves an INVALID index that IF NOT EXISTS then
-- skips: DROP INDEX it and apply again.
CREATE INDEX CONCURRENTLY IF NOT EXISTS connections_quic_tp_fp ON reqlog.connections (quic_tp_fingerprint);
CREATE INDEX IF NOT EXISTS connections_ts ON reqlog.connections (ts);
CREATE INDEX IF NOT EXISTS connections_src_ts ON reqlog.connections (src_ip, ts);
CREATE INDEX IF NOT EXISTS connections_fp ON reqlog.connections (hello_fingerprint);
CREATE INDEX IF NOT EXISTS requests_conn ON reqlog.requests (conn_id);

-- Added 2026-12-03: packets per public source / protocol / port per interval, as
-- the l4lb's XDP program counted them (written by metricsgw from its cumulative
-- counters) — the layer below connections, where SYN-only scanners show.
CREATE TABLE IF NOT EXISTS reqlog.packet_counts (
    id       text PRIMARY KEY,
    ts       timestamptz NOT NULL,
    node     text NOT NULL,
    src_ip   inet,
    protocol text,
    port     integer,
    packets  bigint
);
-- open_port: true = a protocol/port open_port lets through to the VIP (traffic
-- aimed at the edge); false = anything else the node received (replies to its own
-- outbound traffic, ...); NULL = the open_port list was not known.
ALTER TABLE reqlog.packet_counts ADD COLUMN IF NOT EXISTS open_port boolean;
-- syn: how many of the packets were pure SYNs (SYN set, ACK clear: connection
-- openings, or a scan that never completes one); NULL = the l4lb did not count
-- them (XDP object built before the per-source SYN counter). Added 2026-12-03.
ALTER TABLE reqlog.packet_counts ADD COLUMN IF NOT EXISTS syn bigint;
CREATE INDEX IF NOT EXISTS packet_counts_ts ON reqlog.packet_counts (ts);
CREATE INDEX IF NOT EXISTS packet_counts_src_ts ON reqlog.packet_counts (src_ip, ts);

-- Added 2026-12-22: per public source and VIP UDP port per interval, the
-- datagrams that started with a QUIC long header (first byte's high bit set),
-- by what the header said — as the l4lb's XDP program counted them, before its
-- source blocks, port filter and port routes dropped or routed them (written by
-- metricsgw from the program's cumulative counters, like packet_counts).
-- connections.quic* hold the Initials a backend's QUIC socket received; this
-- also holds the ones that never reached one. The fields are the bytes as
-- sent, uninterpreted: version (1 = v1, 1798521807 = 0x6b3343cf = v2, 0 =
-- Version Negotiation; (version & x'0f0f0f0f'::bigint) = x'0a0a0a0a'::bigint
-- is a reserved greasing version); fixed_bit: the first byte's 0x40 bit (v1
-- and v2 set it); long_type: its two packet type bits (v1: 0 Initial, 1 0-RTT,
-- 2 Handshake, 3 Retry; v2: 1 Initial, 2 0-RTT, 3 Handshake, 0 Retry);
-- dcid_len / scid_len: the connection ID length bytes, 0..255 (v1 and v2 allow
-- at most 20); scid_len NULL = the datagram ended before that byte. Any UDP
-- port counts, so a row on a port that does not serve QUIC is a payload that
-- only starts with a byte of 0x80 or more. A datagram shorter than first byte
-- + version + DCID length (6 bytes) is not counted, nor is one in an IPv4
-- packet with options or a non-first fragment (the l4lb passes or drops those
-- before it reads the UDP header). open_port: as in
-- packet_counts (udp/port). No row before the l4lb's XDP object has the
-- counter.
CREATE TABLE IF NOT EXISTS reqlog.quic_long_counts (
    id        text PRIMARY KEY,
    ts        timestamptz NOT NULL,
    node      text NOT NULL,
    src_ip    inet,
    port      integer,
    version   bigint,
    fixed_bit boolean,
    long_type smallint,
    dcid_len  smallint,
    scid_len  smallint,
    packets   bigint,
    open_port boolean
);
CREATE INDEX IF NOT EXISTS quic_long_counts_ts ON reqlog.quic_long_counts (ts);
CREATE INDEX IF NOT EXISTS quic_long_counts_src_ts ON reqlog.quic_long_counts (src_ip, ts);

CREATE INDEX IF NOT EXISTS requests_ts ON reqlog.requests (ts);
CREATE INDEX IF NOT EXISTS requests_src_ts ON reqlog.requests (src_ip, ts);
CREATE INDEX IF NOT EXISTS requests_path ON reqlog.requests (path);

-- Added 2026-12-03: IP range -> ASN, from iptoasn.com (public domain), reloaded
-- daily by metricsgw (TRUNCATE + COPY in one transaction). asn_of() looks an
-- address up: the range with the greatest start at or below it, if it reaches it.
CREATE TABLE IF NOT EXISTS reqlog.asn_ranges (
    start_ip inet NOT NULL,
    end_ip   inet NOT NULL,
    asn      bigint NOT NULL,
    country  text,
    org      text
);
CREATE INDEX IF NOT EXISTS asn_ranges_start ON reqlog.asn_ranges (start_ip);

CREATE OR REPLACE FUNCTION reqlog.asn_of(ip inet, OUT asn bigint, OUT country text, OUT org text)
    LANGUAGE sql STABLE AS $$
    SELECT a.asn, a.country, a.org FROM (
        SELECT * FROM reqlog.asn_ranges
        WHERE start_ip <= ip AND family(start_ip) = family(ip)
        ORDER BY start_ip DESC LIMIT 1
    ) a WHERE a.end_ip >= ip
$$;

-- Retention: popcache's writer may delete only records older than keep_days.
CREATE OR REPLACE FUNCTION reqlog.prune(keep_days integer) RETURNS bigint
    LANGUAGE sql SECURITY DEFINER SET search_path = reqlog, pg_temp AS $$
    WITH gone_r AS (
        DELETE FROM reqlog.requests WHERE ts < now() - make_interval(days => greatest(keep_days, 1))
        RETURNING 1
    ), gone_c AS (
        DELETE FROM reqlog.connections WHERE ts < now() - make_interval(days => greatest(keep_days, 1))
        RETURNING 1
    ), gone_p AS (
        DELETE FROM reqlog.packet_counts WHERE ts < now() - make_interval(days => greatest(keep_days, 1))
        RETURNING 1
    ), gone_q AS (
        DELETE FROM reqlog.quic_long_counts WHERE ts < now() - make_interval(days => greatest(keep_days, 1))
        RETURNING 1
    ) SELECT (SELECT count(*) FROM gone_r) + (SELECT count(*) FROM gone_c) + (SELECT count(*) FROM gone_p)
        + (SELECT count(*) FROM gone_q)
$$;
REVOKE ALL ON FUNCTION reqlog.prune(integer) FROM PUBLIC;

-- Added 2026-12-03: the catalog of attack targets (notes/ai/2026_12_03_edge_catalog.md),
-- material for the edge agent to build responses from. One row = one target,
-- grouped from the records by nodewatch's edge pass (role reqlog_catalog): the
-- matcher (kind/layer/method/path/head) comes from the records only; the model
-- may write hypothesis (and protocol where the rules left it NULL), an unverified
-- guess. ref_* / expected come from the reference tables below.
CREATE TABLE IF NOT EXISTS reqlog.targets (
    id            text PRIMARY KEY,  -- hash of the matcher
    kind          text NOT NULL,     -- http | raw
    layer         text,              -- plain | inside_tls | tls_port_not_tls (raw)
    method        text,              -- http
    path          text,              -- http, without the query
    head          bytea,             -- raw: the first line (or 16 bytes), at most 64
    protocol      text,
    first_seen    timestamptz,
    last_seen     timestamptz,
    hits          bigint,
    sources       bigint,
    sample_ids    text[],            -- reqlog.requests / reqlog.connections ids
    ref_source    text,              -- nuclei | recog | NULL (unknown)
    ref_ids       text[],
    expected      jsonb,             -- what the references say a hit looks like
    hypothesis    text,              -- the model's guess: what it looks for, what it expects back
    hypothesis_by text,
    annotated_at  timestamptz,
    notified_at   timestamptz,       -- the operator was told about this unknown shape
    status        text NOT NULL DEFAULT 'new',  -- new | annotated | ignored
    updated_at    timestamptz
);
CREATE INDEX IF NOT EXISTS targets_last_seen ON reqlog.targets (last_seen);
-- protocol_by: who named the protocol — 'rules' (the fixed signatures; only these
-- are matched against Recog) or 'model' (the edge pass's guess, never a reference).
ALTER TABLE reqlog.targets ADD COLUMN IF NOT EXISTS protocol_by text;

-- Reference data, replaced daily by metricsgw (TRUNCATE + COPY in one transaction).
-- nuclei-templates (MIT): one row per (template, request path); path_like is a
-- LIKE pattern ({{...}} variables -> %), templates that only read / are left out.
CREATE TABLE IF NOT EXISTS reqlog.ref_nuclei (
    template_id text NOT NULL,
    name        text,
    severity    text,
    tags        text[],
    method      text NOT NULL,
    path_like   text NOT NULL,
    matchers    jsonb
);
CREATE INDEX IF NOT EXISTS ref_nuclei_method ON reqlog.ref_nuclei (method);
-- Rapid7 Recog (BSD-2-Clause): fingerprints of real products' responses, by protocol.
CREATE TABLE IF NOT EXISTS reqlog.ref_recog (
    file        text NOT NULL,
    protocol    text NOT NULL,
    description text,
    pattern     text NOT NULL,
    params      jsonb,
    examples    text[]
);
CREATE INDEX IF NOT EXISTS ref_recog_protocol ON reqlog.ref_recog (protocol);

GRANT USAGE ON SCHEMA reqlog TO reqlog_writer, reqlog_reader, reqlog_catalog;
GRANT INSERT ON reqlog.requests TO reqlog_writer;
-- ON CONFLICT (id) needs SELECT on the conflict column; id only, so the writer
-- still cannot read what was recorded.
GRANT SELECT (id) ON reqlog.requests TO reqlog_writer;
GRANT EXECUTE ON FUNCTION reqlog.prune(integer) TO reqlog_writer;
GRANT SELECT ON reqlog.requests TO reqlog_reader;
GRANT INSERT ON reqlog.connections TO reqlog_writer;
GRANT SELECT (id) ON reqlog.connections TO reqlog_writer;
GRANT SELECT ON reqlog.connections TO reqlog_reader;
GRANT INSERT ON reqlog.packet_counts TO reqlog_writer;
GRANT SELECT (id) ON reqlog.packet_counts TO reqlog_writer;
GRANT SELECT ON reqlog.packet_counts TO reqlog_reader;
GRANT INSERT ON reqlog.quic_long_counts TO reqlog_writer;
GRANT SELECT (id) ON reqlog.quic_long_counts TO reqlog_writer;
GRANT SELECT ON reqlog.quic_long_counts TO reqlog_reader;
GRANT TRUNCATE, INSERT ON reqlog.asn_ranges TO reqlog_writer;
GRANT SELECT ON reqlog.asn_ranges TO reqlog_reader;
GRANT EXECUTE ON FUNCTION reqlog.asn_of(inet) TO reqlog_reader;
GRANT SELECT, INSERT, UPDATE ON reqlog.targets TO reqlog_catalog;
GRANT SELECT ON reqlog.requests, reqlog.connections, reqlog.packet_counts,
    reqlog.ref_nuclei, reqlog.ref_recog, reqlog.asn_ranges TO reqlog_catalog;
GRANT EXECUTE ON FUNCTION reqlog.asn_of(inet) TO reqlog_catalog;
GRANT TRUNCATE, INSERT ON reqlog.ref_nuclei, reqlog.ref_recog TO reqlog_writer;
GRANT SELECT ON reqlog.targets, reqlog.ref_nuclei, reqlog.ref_recog TO reqlog_reader;
-- A live database ran init.sh's REVOKE ALL ON DATABASE before this role existed.
GRANT CONNECT ON DATABASE reqlog TO reqlog_catalog;
