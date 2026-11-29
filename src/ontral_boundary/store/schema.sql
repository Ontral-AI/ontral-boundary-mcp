-- Ontral Boundary local store, schema version 1 (BM-02).
--
-- Every record table has the same authenticated core: the record ID, its schema version,
-- the signing key's non-secret ID, the creation time, the canonical record JSON and an
-- HMAC-SHA256 (record_mac) over all of these plus the table's indexed columns. Rows whose
-- MAC does not verify are never returned as data. verify_state is the only unauthenticated
-- column; it can only make a row less trusted (UNVERIFIED after a rekey, QUARANTINED by doctor).
-- The store opens a database only if its schema objects equal exactly the ones below.

CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    sql_sha256 TEXT NOT NULL,
    applied_ms INTEGER NOT NULL
);

CREATE TABLE environments (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED')),
    updated_ms INTEGER NOT NULL
);

CREATE TABLE components (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED'))
);

CREATE TABLE specs (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED'))
);

CREATE TABLE approvals (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED')),
    spec_id TEXT NOT NULL
);
CREATE INDEX approvals_spec ON approvals (spec_id);

CREATE TABLE audits (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED')),
    status TEXT NOT NULL,
    owner_pid INTEGER NOT NULL,
    owner_start TEXT,
    owner_host TEXT NOT NULL,
    terminal_reason TEXT,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX audits_status ON audits (status);

-- Terminal audit records are immutable and audits are never deleted. Only verify_state may
-- change on a terminal row (it can only lower trust).
CREATE TRIGGER audits_terminal_immutable
BEFORE UPDATE OF id, schema_version, key_id, created_ms, record_json, record_mac, status, owner_pid, owner_start,
    owner_host, terminal_reason, updated_ms ON audits
WHEN OLD.status IN ('COMPLETED', 'INCOMPLETE', 'CANCELLED', 'FAILED')
BEGIN
    SELECT RAISE(ABORT, 'terminal audit records are immutable');
END;

CREATE TRIGGER audits_never_deleted
BEFORE DELETE ON audits
BEGIN
    SELECT RAISE(ABORT, 'audit records are never deleted');
END;

CREATE TABLE runs (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED')),
    audit_id TEXT NOT NULL REFERENCES audits (id),
    updated_ms INTEGER NOT NULL
);
CREATE INDEX runs_audit ON runs (audit_id);

CREATE TABLE receipts (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED')),
    audit_id TEXT NOT NULL
);
CREATE INDEX receipts_audit ON receipts (audit_id);

CREATE TABLE findings (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED')),
    audit_id TEXT,
    evidence_level TEXT NOT NULL,
    event_count INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX findings_audit ON findings (audit_id);

CREATE TABLE finding_events (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED')),
    finding_id TEXT NOT NULL REFERENCES findings (id),
    seq INTEGER NOT NULL,
    UNIQUE (finding_id, seq)
);

-- Finding events are append-only: no update of an authenticated column, no delete.
CREATE TRIGGER finding_events_append_only
BEFORE UPDATE OF id, schema_version, key_id, created_ms, record_json, record_mac, finding_id, seq ON finding_events
BEGIN
    SELECT RAISE(ABORT, 'finding events are append-only');
END;

CREATE TRIGGER finding_events_never_deleted
BEFORE DELETE ON finding_events
BEGIN
    SELECT RAISE(ABORT, 'finding events are never deleted');
END;

CREATE TABLE witnesses (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED'))
);

CREATE TABLE packets (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED')),
    audit_id TEXT NOT NULL
);
CREATE INDEX packets_audit ON packets (audit_id);

CREATE TABLE diffs (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED'))
);

CREATE TABLE artifacts (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED')),
    digest TEXT NOT NULL,
    kind TEXT NOT NULL,
    audit_id TEXT
);
CREATE INDEX artifacts_digest ON artifacts (digest);
CREATE INDEX artifacts_kind ON artifacts (kind, created_ms);

CREATE TABLE idempotency_keys (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED'))
);

CREATE TABLE handles (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED')),
    handle TEXT NOT NULL,
    state TEXT NOT NULL,
    state_ms INTEGER NOT NULL
);
CREATE INDEX handles_handle ON handles (handle);
CREATE INDEX handles_state ON handles (state, state_ms);

CREATE TABLE stat_cache (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    record_mac TEXT NOT NULL,
    verify_state TEXT NOT NULL DEFAULT 'SIGNED' CHECK (verify_state IN ('SIGNED', 'UNVERIFIED', 'QUARANTINED')),
    namespace TEXT NOT NULL
);
CREATE INDEX stat_cache_namespace ON stat_cache (namespace);
