-- I8: Die Übersicht fragt den letzten Eintrag einer Aktion ab, etwa die
-- letzte Serversicherung (server.backup). Der Index hält das schnell, auch
-- wenn das Audit-Log wächst.

CREATE INDEX audit_log_action ON audit_log(action, at);
