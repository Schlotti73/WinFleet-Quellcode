-- M5/M6: Wie ein Lauf zustande kam (Fenster, nachgeholt, von Hand,
-- Verschiebungen) als JSON aus RunData.schedule.
ALTER TABLE runs ADD COLUMN schedule TEXT NOT NULL DEFAULT '';
