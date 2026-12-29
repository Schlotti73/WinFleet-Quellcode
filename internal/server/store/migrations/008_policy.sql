-- M5: Einstellungen und Ausnahmen je Bereich (global, Gruppe, PC). Die
-- Auflösung PC vor Gruppe vor global macht internal/server/policy.

-- scope: global (scope_id ''), group (scope_id = groups.id) oder pc
-- (scope_id = agents.id). value ist JSON, die Schlüssel prüft policy.
CREATE TABLE settings (
    scope      TEXT    NOT NULL CHECK (scope IN ('global', 'group', 'pc')),
    scope_id   TEXT    NOT NULL DEFAULT '',
    key        TEXT    NOT NULL,
    value      TEXT    NOT NULL,
    updated_at INTEGER NOT NULL,
    updated_by TEXT    NOT NULL,
    PRIMARY KEY (scope, scope_id, key)
);

-- action exclude nimmt aus, allow hebt eine allgemeinere Ausnahme für diesen
-- Bereich auf. Die spezifischere Regel gewinnt (E16).
CREATE TABLE exclusions (
    id         INTEGER PRIMARY KEY,
    scope      TEXT    NOT NULL CHECK (scope IN ('global', 'group', 'pc')),
    scope_id   TEXT    NOT NULL DEFAULT '',
    kind       TEXT    NOT NULL CHECK (kind IN ('package', 'kb')),
    target     TEXT    NOT NULL,
    action     TEXT    NOT NULL CHECK (action IN ('exclude', 'allow')),
    reason     TEXT    NOT NULL DEFAULT '',
    until      INTEGER,
    created_at INTEGER NOT NULL,
    created_by TEXT    NOT NULL
);
CREATE INDEX exclusions_scope ON exclusions (scope, scope_id);

-- Zustand aus dem Heartbeat ab Agent 0.6.0.
ALTER TABLE agents ADD COLUMN logged_on_users INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agents ADD COLUMN deferrals INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agents ADD COLUMN next_window INTEGER;
ALTER TABLE agents ADD COLUMN policy_version TEXT NOT NULL DEFAULT '';
