-- M7: Software-Aufträge, Freigabe für Uninstall-Install und Hinweise auf
-- Programme, die nach einem Auftrag fehlen.

-- Paket eines Software-Auftrags (winget.install, .uninstall, .reinstall,
-- .upgrade), damit sich Aufträge je Paket finden lassen.
ALTER TABLE jobs ADD COLUMN package_id TEXT NOT NULL DEFAULT '';
UPDATE jobs SET package_id = coalesce(json_extract(params, '$.id'), '')
    WHERE name IN ('winget.install', 'winget.uninstall', 'winget.reinstall', 'winget.upgrade') AND json_valid(params);
CREATE INDEX jobs_package ON jobs (package_id) WHERE package_id <> '';

-- Freigabe je Paket (E13): Nach einem gescheiterten Upgrade läuft
-- automatisch Uninstall-Install. Ohne Eintrag: nur per Klick.
CREATE TABLE package_flags (
    package_id     TEXT    NOT NULL PRIMARY KEY COLLATE NOCASE,
    reinstall_auto INTEGER NOT NULL DEFAULT 0,
    note           TEXT    NOT NULL DEFAULT '',
    updated_at     INTEGER NOT NULL,
    updated_by     TEXT    NOT NULL
);

-- Ein Programm fehlt nach einem Auftrag (missing_after,
-- missing_after_failure) oder Uninstall-Install wurde unterbrochen. Der
-- Hinweis bleibt, bis ein späteres Inventar das Paket wieder zeigt oder
-- jemand ihn als erledigt markiert.
CREATE TABLE package_alerts (
    id          INTEGER PRIMARY KEY,
    agent_id    TEXT    NOT NULL REFERENCES agents (id),
    package_id  TEXT    NOT NULL,
    name        TEXT    NOT NULL DEFAULT '',
    job_id      TEXT    NOT NULL,
    kind        TEXT    NOT NULL,
    detail      TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    resolved_at INTEGER,
    resolved_by TEXT    NOT NULL DEFAULT '',
    UNIQUE (job_id, package_id)
);
CREATE INDEX package_alerts_open ON package_alerts (agent_id) WHERE resolved_at IS NULL;
