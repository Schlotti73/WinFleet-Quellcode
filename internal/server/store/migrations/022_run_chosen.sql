-- Läufe mit einzeln ausgewählten Windows-Updates (E48). Sie zählen nicht als
-- regelmäßiger Durchgang Windows Update: Ein einzelner Treiber soll die
-- Warnung nach 14 Tagen (E19) nicht aufschieben.
ALTER TABLE runs ADD COLUMN chosen INTEGER NOT NULL DEFAULT 0;
