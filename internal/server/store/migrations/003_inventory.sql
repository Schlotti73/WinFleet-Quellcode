-- M3: Inventar je Agent. Nur der neueste Stand wird gehalten.

ALTER TABLE agents ADD COLUMN inventory_at INTEGER;

-- Ohne Primärschlüssel auf (agent_id, package_id): winget kann dieselbe ID
-- mehrfach melden (etwa in zwei Architekturen).
CREATE TABLE inventory (
    id                INTEGER PRIMARY KEY,
    agent_id          TEXT    NOT NULL REFERENCES agents (id),
    package_id        TEXT    NOT NULL,
    name              TEXT    NOT NULL DEFAULT '',
    source            TEXT    NOT NULL DEFAULT '',
    installed_version TEXT    NOT NULL DEFAULT '',
    available_version TEXT    NOT NULL DEFAULT '',
    update_available  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX inventory_agent ON inventory (agent_id);
CREATE INDEX inventory_package ON inventory (package_id);
