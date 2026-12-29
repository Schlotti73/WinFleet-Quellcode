-- E20: letzter Stand von Microsoft Defender je PC, wie ihn der Heartbeat
-- meldet (protocol.DefenderStatus als JSON). Leer, solange der Agent ihn nicht
-- meldet (vor E20).

ALTER TABLE agents ADD COLUMN defender TEXT NOT NULL DEFAULT '';
