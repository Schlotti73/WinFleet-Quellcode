-- E34: Stand der automatischen Suche nach Windows-Updates je PC
-- (protocol.UpdateStatus als JSON). Leer, solange der Agent keinen meldet
-- (vor 0.10.0).

ALTER TABLE agents ADD COLUMN update_status TEXT NOT NULL DEFAULT '';
