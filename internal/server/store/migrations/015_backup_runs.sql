-- B3 Teil 2 (S7, I22, I23): Sicherungsläufe der PCs. Was ein Lauf
-- hochgeladen hat, steht im Index backup.db (pending); hier steht der Lauf
-- selbst, für den Verlauf, die Höchstmenge je Lauf (Median der letzten
-- Läufe) und den SHA-256 des letzten Manifests.
--
-- status: running, done, aborted, failed oder halted (Höchstmenge
-- erreicht, I23). uploaded zählt die Bytes aller hochgeladenen Chunks,
-- stored die davon neu gespeicherten. report ist der Bericht des Agents
-- als JSON (protocol.BackupReport), leer ohne Bericht. released_at und
-- released_by: Ein Admin hat den angehaltenen Lauf freigegeben (I23); bis
-- zum nächsten Stand beginnen die Läufe des PCs ohne Höchstmenge.
CREATE TABLE backup_runs (
    id              TEXT    PRIMARY KEY,
    agent_id        TEXT    NOT NULL,
    trigger         TEXT    NOT NULL,
    command_id      TEXT    NOT NULL DEFAULT '',
    policy_version  TEXT    NOT NULL,
    status          TEXT    NOT NULL CHECK (status IN ('running', 'done', 'aborted', 'failed', 'halted')),
    reason          TEXT    NOT NULL DEFAULT '',
    detail          TEXT    NOT NULL DEFAULT '',
    started_at      INTEGER NOT NULL,
    ended_at        INTEGER,
    limit_bytes     INTEGER NOT NULL DEFAULT 0,
    uploaded        INTEGER NOT NULL DEFAULT 0,
    stored          INTEGER NOT NULL DEFAULT 0,
    chunks          INTEGER NOT NULL DEFAULT 0,
    snapshot        TEXT    NOT NULL DEFAULT '',
    manifest_sha256 TEXT    NOT NULL DEFAULT '',
    files           INTEGER NOT NULL DEFAULT 0,
    size            INTEGER NOT NULL DEFAULT 0,
    report          TEXT    NOT NULL DEFAULT '',
    released_at     INTEGER,
    released_by     TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX backup_runs_agent ON backup_runs (agent_id, started_at);

-- I13, Quelle 3: Markierungsdateien. Der Agent meldet wartende im Bericht
-- eines Laufs (pending); erst nach Bestätigung nimmt die
-- Sicherungs-Policy sie auf (confirmed). agent_id leer: Markierung des
-- Servers selbst (Datenordner, Repository, Kopie, Serversicherung), vom
-- Server bestätigt und für alle PCs in der Policy; sie wirkt nur auf dem
-- Server-PC, denn Volume-GUIDs sind eindeutig. path wie im Protokoll
-- (\ für die Wurzel), path_key in Kleinbuchstaben für den Vergleich.
CREATE TABLE backup_markers (
    agent_id     TEXT    NOT NULL,
    volume       TEXT    NOT NULL,
    path         TEXT    NOT NULL,
    path_key     TEXT    NOT NULL,
    sha256       TEXT    NOT NULL,
    content      TEXT    NOT NULL DEFAULT '',
    state        TEXT    NOT NULL CHECK (state IN ('pending', 'confirmed')),
    files        INTEGER NOT NULL DEFAULT 0,
    bytes        INTEGER NOT NULL DEFAULT 0,
    seen_at      INTEGER NOT NULL,
    confirmed_at INTEGER,
    confirmed_by TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (agent_id, volume, path_key, sha256)
);

-- I13: Volumes von Repository und zweiter Kopie. Nur dort nimmt die
-- Kennungsdatei des Repositorys das ganze Volume aus. Der Server trägt sie
-- beim Start und regelmäßig ein.
CREATE TABLE backup_server_volumes (
    volume TEXT PRIMARY KEY
);

-- I24: öffentlicher Schlüssel für die Guardian-Zertifikate aus
-- backup/repo.json, für die Sicherungs-Policy. Der Server trägt ihn wie die
-- Volumes beim Start und regelmäßig ein; höchstens eine Zeile.
CREATE TABLE backup_server_keys (
    name  TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- I15: Seit wann die Sicherung für einen PC aktiv ist. „Sicherung
-- überfällig“ zählt erst ab hier, damit ein eben eingeschalteter PC oder
-- einer mit lange zurückliegendem Stand nicht sofort überfällig ist. Die
-- Wartung trägt ein und löscht, wenn die Sicherung aus ist.
CREATE TABLE backup_active (
    agent_id TEXT PRIMARY KEY,
    since    INTEGER NOT NULL
);

-- S10: dauerhaft behaltene Stände. Das Aufräumen lässt sie stehen, gleich
-- was die Regel sagt. Die Zeile bleibt, wenn der PC gelöscht wird; seine
-- Stände liegen ja noch. created ist der Zeitpunkt des Stands, für die
-- Anzeige ohne Index.
CREATE TABLE backup_keep (
    snapshot TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    created  INTEGER NOT NULL,
    kept_at  INTEGER NOT NULL,
    kept_by  TEXT NOT NULL,
    note     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX backup_keep_agent ON backup_keep(agent_id);

-- I20: aus allen Ständen eines PCs entfernte Pfade. Holt jemand einen Stand
-- aus der Karenz zurück, entfernt der Server sie dort erneut, damit der
-- Pfad nicht mit dem Stand wiederkommt.
CREATE TABLE backup_removed_paths (
    agent_id   TEXT NOT NULL,
    path       TEXT NOT NULL COLLATE NOCASE,
    removed_at INTEGER NOT NULL,
    removed_by TEXT NOT NULL,
    PRIMARY KEY (agent_id, path)
);
