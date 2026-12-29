-- E19, E36: Zustand der automatischen Installation von Windows je PC
-- (protocol.AutoUpdateStatus als JSON). Leer, solange der Agent keinen
-- meldet (vor 0.10.1).

ALTER TABLE agents ADD COLUMN auto_update TEXT NOT NULL DEFAULT '';
