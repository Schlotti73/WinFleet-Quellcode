-- Ausnahmen für Windows-Updates ohne KB-Nummer (E48): Art 'update' mit der
-- UpdateID von Microsoft. label ist der Titel des Updates zur Anzeige, denn
-- die Kennung allein sagt niemandem etwas. SQLite ändert ein CHECK nur über
-- eine neue Tabelle.
CREATE TABLE exclusions_new (
    id         INTEGER PRIMARY KEY,
    scope      TEXT    NOT NULL CHECK (scope IN ('global', 'group', 'pc')),
    scope_id   TEXT    NOT NULL DEFAULT '',
    kind       TEXT    NOT NULL CHECK (kind IN ('package', 'kb', 'update')),
    target     TEXT    NOT NULL,
    action     TEXT    NOT NULL CHECK (action IN ('exclude', 'allow')),
    reason     TEXT    NOT NULL DEFAULT '',
    until      INTEGER,
    created_at INTEGER NOT NULL,
    created_by TEXT    NOT NULL,
    label      TEXT    NOT NULL DEFAULT ''
);
INSERT INTO exclusions_new (id, scope, scope_id, kind, target, action, reason, until, created_at, created_by)
    SELECT id, scope, scope_id, kind, target, action, reason, until, created_at, created_by FROM exclusions;
DROP TABLE exclusions;
ALTER TABLE exclusions_new RENAME TO exclusions;
CREATE INDEX exclusions_scope ON exclusions (scope, scope_id);
