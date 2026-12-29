-- E39, E40: Größe je Programm mit Herkunft ('installer' oder 'measured') und
-- Zeitpunkt der Messung, dazu die Entfernbarkeit nicht verwalteter Programme
-- (protocol.Removal…). Leer, solange der Agent nichts davon meldet (vor
-- 0.10.2).

ALTER TABLE inventory ADD COLUMN size INTEGER NOT NULL DEFAULT 0;
ALTER TABLE inventory ADD COLUMN size_from TEXT NOT NULL DEFAULT '';
ALTER TABLE inventory ADD COLUMN measured_at INTEGER;
ALTER TABLE inventory ADD COLUMN removal TEXT NOT NULL DEFAULT '';
