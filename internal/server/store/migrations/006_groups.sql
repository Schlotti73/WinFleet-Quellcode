-- M4: Gruppen. Ein PC gehört zu höchstens einer Gruppe; Einstellungen und
-- Ausnahmen je Gruppe folgen in M5.

CREATE TABLE groups (
    id         INTEGER PRIMARY KEY,
    name       TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    created_at INTEGER NOT NULL,
    created_by TEXT    NOT NULL
);

ALTER TABLE agents ADD COLUMN group_id INTEGER REFERENCES groups (id) ON DELETE SET NULL;
CREATE INDEX agents_group ON agents (group_id);

-- Für „letzter Lauf je PC“.
CREATE INDEX jobs_agent_name ON jobs (agent_id, name, issued_at);
