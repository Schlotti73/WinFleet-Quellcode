-- M4: Konten für das Webinterface (E10). Alle Konten sind Admins.

-- name ist klein geschrieben und unveränderlich; das TOTP-Geheimnis ist mit
-- dem Schlüssel aus totp.key verschlüsselt und an den Namen gebunden.
CREATE TABLE users (
    id             INTEGER PRIMARY KEY,
    name           TEXT    NOT NULL UNIQUE,
    password_hash  TEXT    NOT NULL,
    totp_secret    BLOB    NOT NULL,
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    created_at     INTEGER NOT NULL,
    created_by     TEXT    NOT NULL,
    disabled_at    INTEGER,
    last_login     INTEGER
);

-- Einmalig nutzbar, nur als SHA-256.
CREATE TABLE recovery_codes (
    id        INTEGER PRIMARY KEY,
    user_id   INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash BLOB    NOT NULL,
    used_at   INTEGER,
    UNIQUE (user_id, code_hash)
);

-- Sitzungen; im Cookie steht das Token, hier nur sein Hash.
CREATE TABLE sessions (
    token_hash BLOB PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    csrf       TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    ip         TEXT    NOT NULL DEFAULT '',
    user_agent TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user ON sessions (user_id);

-- Einrichtungslinks für neue Konten. Der erste entsteht beim Start, solange
-- es kein Konto gibt; weitere über die Kommandozeile.
CREATE TABLE setup_links (
    id         INTEGER PRIMARY KEY,
    token_hash BLOB    NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    created_by TEXT    NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER,
    user_id    INTEGER REFERENCES users (id)
);

-- Fehlversuche je Kontoname ("name:<name>", auch für unbekannte Namen, damit
-- die Sperre nicht verrät, ob ein Konto existiert) und je IP ("ip:<ip>").
CREATE TABLE login_throttle (
    key          TEXT PRIMARY KEY,
    failures     INTEGER NOT NULL,
    locked_until INTEGER,
    updated_at   INTEGER NOT NULL
);
