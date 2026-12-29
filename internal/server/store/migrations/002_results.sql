-- M2: Ergebnisse von Aufträgen aus dem Spool des Agents.

ALTER TABLE jobs ADD COLUMN started_at INTEGER;
ALTER TABLE jobs ADD COLUMN finished_at INTEGER;
ALTER TABLE jobs ADD COLUMN result TEXT NOT NULL DEFAULT '';
