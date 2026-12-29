-- M1: Agents, Zertifikate, Beitritts-Tokens, Aufträge, Audit-Log.

CREATE TABLE audit_log (
    id     INTEGER PRIMARY KEY,
    at     INTEGER NOT NULL,
    actor  TEXT    NOT NULL,
    ip     TEXT    NOT NULL DEFAULT '',
    action TEXT    NOT NULL,
    target TEXT    NOT NULL DEFAULT '',
    detail TEXT    NOT NULL DEFAULT ''
);

-- Das Audit-Log ist nur anhängbar.
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log ist unveränderlich'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log ist unveränderlich'); END;

CREATE TABLE agents (
    id              TEXT PRIMARY KEY,
    hostname        TEXT    NOT NULL,
    status          TEXT    NOT NULL CHECK (status IN ('active', 'revoked')),
    os_family       TEXT    NOT NULL,
    os_version      TEXT    NOT NULL,
    os_build        INTEGER NOT NULL,
    os_edition      TEXT    NOT NULL DEFAULT '',
    os_arch         TEXT    NOT NULL,
    agent_version   TEXT    NOT NULL,
    runtime_version TEXT    NOT NULL DEFAULT '',
    reboot_pending  INTEGER NOT NULL DEFAULT 0,
    busy            INTEGER NOT NULL DEFAULT 0,
    enrolled_at     INTEGER NOT NULL,
    last_seen       INTEGER,
    last_ip         TEXT    NOT NULL DEFAULT '',
    revoked_at      INTEGER
);

-- Ein Agent kann mehrere Zertifikate haben (Erneuerung). Ein älteres
-- Zertifikat wird gesperrt, sobald der Agent das neuere zum ersten Mal nutzt.
CREATE TABLE certificates (
    serial     TEXT PRIMARY KEY,
    agent_id   TEXT    NOT NULL REFERENCES agents (id),
    not_before INTEGER NOT NULL,
    not_after  INTEGER NOT NULL,
    issued_at  INTEGER NOT NULL,
    first_used INTEGER,
    revoked_at INTEGER,
    revoke_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX certificates_agent ON certificates (agent_id);

-- Tokens liegen nur als SHA-256 vor.
CREATE TABLE enrollment_tokens (
    id         INTEGER PRIMARY KEY,
    token_hash BLOB    NOT NULL UNIQUE,
    note       TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    created_by TEXT    NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER,
    agent_id   TEXT REFERENCES agents (id)
);

CREATE TABLE jobs (
    id           TEXT PRIMARY KEY,
    agent_id     TEXT    NOT NULL REFERENCES agents (id),
    name         TEXT    NOT NULL,
    params       TEXT    NOT NULL DEFAULT '',
    issued_at    INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    status       TEXT    NOT NULL CHECK (status IN
                   ('pending', 'delivered', 'accepted', 'rejected', 'expired', 'done', 'failed', 'cancelled')),
    created_by   TEXT    NOT NULL,
    delivered_at INTEGER,
    deliveries   INTEGER NOT NULL DEFAULT 0,
    acked_at     INTEGER,
    error        TEXT    NOT NULL DEFAULT '',
    detail       TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX jobs_agent_status ON jobs (agent_id, status);
