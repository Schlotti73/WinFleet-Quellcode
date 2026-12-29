-- M8: Agent-Releases und Laufzeitpakete. Die Dateien liegen im Datenordner
-- unter releases\, hier stehen die Angaben aus den signierten Manifesten.

CREATE TABLE runtime_releases (
    version         TEXT    PRIMARY KEY,
    sha256          TEXT    NOT NULL,
    manifest_sha256 TEXT    NOT NULL,
    size            INTEGER NOT NULL,
    pwsh_version    TEXT    NOT NULL DEFAULT '',
    module_version  TEXT    NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    imported_at     INTEGER NOT NULL,
    imported_by     TEXT    NOT NULL
);

CREATE TABLE agent_releases (
    version         TEXT    PRIMARY KEY,
    min_version     TEXT    NOT NULL,
    sha256          TEXT    NOT NULL,
    size            INTEGER NOT NULL,
    runtime_version TEXT    NOT NULL,
    runtime_sha256  TEXT    NOT NULL,
    notes           TEXT    NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    imported_at     INTEGER NOT NULL,
    imported_by     TEXT    NOT NULL,
    -- 0: ohne Signaturprüfung importiert (nur VM-Proben). Der Agent prüft
    -- trotzdem selbst.
    verified        INTEGER NOT NULL DEFAULT 1,
    -- Freigegeben heißt: Maßstab für „Agent veraltet“.
    approved_at     INTEGER,
    approved_by     TEXT    NOT NULL DEFAULT ''
);
