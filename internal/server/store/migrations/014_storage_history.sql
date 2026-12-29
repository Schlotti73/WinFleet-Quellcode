-- B4: Zeitverlauf der Seite Speicher und Grundlage der Hochrechnung nach
-- dem Pilot. Ein Messpunkt je Tag (Ortszeit des Servers) aus
-- backup/health.json; ein späterer Stand desselben Tages ersetzt ihn.
-- Bleibt dauerhaft, ein Jahr sind 365 Zeilen.

CREATE TABLE storage_history (
    day       TEXT    PRIMARY KEY,  -- 2006-01-02
    at        INTEGER NOT NULL,     -- Stand von health.json
    snapshots INTEGER NOT NULL,
    logical   INTEGER NOT NULL,     -- Daten in allen Ständen
    uniq      INTEGER NOT NULL,     -- nach Deduplizierung
    stored    INTEGER NOT NULL,     -- gespeichert, nach zstd
    packs     INTEGER NOT NULL,
    used      INTEGER NOT NULL,     -- belegt auf dem Laufwerk, 0 wenn unbekannt
    total     INTEGER NOT NULL      -- Größe des Laufwerks, 0 wenn unbekannt
);

CREATE TABLE storage_history_pc (
    day       TEXT    NOT NULL REFERENCES storage_history(day) ON DELETE CASCADE,
    pc        TEXT    NOT NULL,     -- Hex-ID des PCs
    snapshots INTEGER NOT NULL,
    logical   INTEGER NOT NULL,
    own       INTEGER NOT NULL,     -- nur dieser PC
    shared    INTEGER NOT NULL,     -- gemeinsam mit anderen PCs
    PRIMARY KEY (day, pc)
);
