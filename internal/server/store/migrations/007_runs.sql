-- M4: Läufe und ihre Pakete für Berichte (E18). Ein Lauf entsteht aus dem
-- Ergebnis eines run.now; seine ID ist die des Auftrags. PC-Name, Gruppe und
-- Versionen werden zum Zeitpunkt des Laufs festgehalten, damit der Bericht
-- auch nach Umbenennungen stimmt. Läufe werden nach 90 Tagen gelöscht.

CREATE TABLE runs (
    id              TEXT PRIMARY KEY,
    agent_id        TEXT    NOT NULL REFERENCES agents (id),
    hostname        TEXT    NOT NULL,
    group_name      TEXT    NOT NULL DEFAULT '',
    agent_version   TEXT    NOT NULL DEFAULT '',
    runtime_version TEXT    NOT NULL DEFAULT '',
    os_version      TEXT    NOT NULL DEFAULT '',
    os_build        INTEGER NOT NULL DEFAULT 0,
    run_trigger     TEXT    NOT NULL,          -- manual (jetzt ausführen), später schedule
    created_by      TEXT    NOT NULL,
    issued_at       INTEGER NOT NULL,
    started_at      INTEGER,
    finished_at     INTEGER NOT NULL,
    status          TEXT    NOT NULL,          -- done oder failed
    error           TEXT    NOT NULL DEFAULT '',
    detail          TEXT    NOT NULL DEFAULT '',
    parts           TEXT    NOT NULL DEFAULT '{}', -- Teil -> {status, error, detail}
    timeline        TEXT    NOT NULL DEFAULT ''    -- Fortschrittsmeldungen als JSON, falls vorhanden
);
CREATE INDEX runs_agent ON runs (agent_id, finished_at);
CREATE INDEX runs_finished ON runs (finished_at);

CREATE TABLE run_items (
    id              INTEGER PRIMARY KEY,
    run_id          TEXT    NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    seq             INTEGER NOT NULL,
    part            TEXT    NOT NULL,
    package_id      TEXT    NOT NULL,
    name            TEXT    NOT NULL DEFAULT '',
    outcome         TEXT    NOT NULL,
    from_version    TEXT    NOT NULL DEFAULT '',
    to_version      TEXT    NOT NULL DEFAULT '',
    attempts        INTEGER NOT NULL DEFAULT 0,
    status          TEXT    NOT NULL DEFAULT '',
    installer_code  INTEGER NOT NULL DEFAULT 0,
    hresult         INTEGER NOT NULL DEFAULT 0,
    reboot_required INTEGER NOT NULL DEFAULT 0,
    error           TEXT    NOT NULL DEFAULT '',
    detail          TEXT    NOT NULL DEFAULT '',
    reason          TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX run_items_run ON run_items (run_id, seq);
