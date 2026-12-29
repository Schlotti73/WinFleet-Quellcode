-- B5 (S17): Neuaufsetzen von Hand. Ein neu aufgesetzter PC hat eine neue ID;
-- ein Admin ordnet ihm den alten PC zu, aus dessen Ständen er dann lesen
-- darf. source_id hat bewusst keinen Verweis auf agents: Der alte PC darf
-- gelöscht sein, seine Stände laufen unter der ID weiter (I19).

CREATE TABLE restore_sources (
    agent_id    TEXT    PRIMARY KEY REFERENCES agents(id),
    source_id   TEXT    NOT NULL,
    source_name TEXT    NOT NULL,  -- Name beim Zuordnen, nur Anzeige
    created_at  INTEGER NOT NULL,
    created_by  TEXT    NOT NULL
);

-- Ende des lokalen Vermerks aus restore-allow, wie der Agent es meldet.
ALTER TABLE agents ADD COLUMN restore_until INTEGER;
