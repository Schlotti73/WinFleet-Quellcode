-- B4 (I13): Markierungsdateien im Webinterface bestätigen oder ablehnen.
-- Eine abgelehnte Markierung bleibt gespeichert, damit sie sich mit gleichem
-- Pfad und Inhalt nicht erneut meldet. SQLite kann eine CHECK-Bedingung nicht
-- ändern, deshalb entsteht die Tabelle neu. label ist das Volume, wie der PC
-- es nennt (etwa C:), nur für die Anzeige. confirmed_at und confirmed_by
-- gelten auch für die Ablehnung.

CREATE TABLE backup_markers_new (
    agent_id     TEXT    NOT NULL,
    volume       TEXT    NOT NULL,
    path         TEXT    NOT NULL,
    path_key     TEXT    NOT NULL,
    sha256       TEXT    NOT NULL,
    label        TEXT    NOT NULL DEFAULT '',
    content      TEXT    NOT NULL DEFAULT '',
    state        TEXT    NOT NULL CHECK (state IN ('pending', 'confirmed', 'rejected')),
    files        INTEGER NOT NULL DEFAULT 0,
    bytes        INTEGER NOT NULL DEFAULT 0,
    seen_at      INTEGER NOT NULL,
    confirmed_at INTEGER,
    confirmed_by TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (agent_id, volume, path_key, sha256)
);

INSERT INTO backup_markers_new(agent_id, volume, path, path_key, sha256, content, state, files, bytes, seen_at, confirmed_at, confirmed_by)
    SELECT agent_id, volume, path, path_key, sha256, content, state, files, bytes, seen_at, confirmed_at, confirmed_by FROM backup_markers;

DROP TABLE backup_markers;
ALTER TABLE backup_markers_new RENAME TO backup_markers;
