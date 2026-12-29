package web

// Texte der Oberfläche, die aus dem Code kommen. Texte, die fest auf einer
// Seite stehen, liegen in den Vorlagen.
const (
	textErrorTitle    = "Fehler"
	textNotFound      = "Diese Seite gibt es nicht."
	textInternal      = "Interner Fehler. Einzelheiten stehen im Serverlog."
	textCSRF          = "Es wurde nichts geändert: Die Seite stammt noch aus einer früheren Anmeldung (CSRF-Token passt nicht). Der Link öffnet sie frisch, danach geht es."
	textLoginFailed   = "Anmeldung fehlgeschlagen. Name, Passwort oder Code stimmt nicht."
	textLoginLocked   = "Zu viele Fehlversuche. Eine neue Anmeldung ist ab %s möglich."
	textLoginExpired  = "Die Sitzung ist abgelaufen. Bitte erneut anmelden."
	textLoggedOut     = "Abgemeldet."
	textSetupInvalid  = "Dieser Einrichtungslink ist ungültig, abgelaufen oder schon benutzt. Einen neuen Link erzeugt der Server beim Start (solange es kein Konto gibt) oder der Befehl winfleet-server invite."
	textSetupMismatch = "Die beiden Passwörter stimmen nicht überein."
	textSetupTaken    = "Dieser Kontoname ist schon vergeben."
	textSetupCode     = "Der Code stimmt nicht. Bitte die Uhrzeit auf dem Telefon prüfen und den aktuellen Code eingeben."
	textSetupExpired  = "Die Einrichtung hat zu lange gedauert. Bitte den Link erneut öffnen."

	textStorageBadID = "Unbekannter Stand."
	textStorageBusy  = "Die Wartung des Repositorys läuft gerade, im Dienst oder auf der Kommandozeile. Bitte in ein paar Minuten erneut versuchen."
	textStorageOpen  = "Das Repository lässt sich nicht öffnen:"
	textStorageNone  = "Die Datensicherung ist auf diesem Server nicht eingerichtet oder der Wiederherstellungscode noch nicht bestätigt (backup-repo init und verify-code)."
	textStorageGone  = "Dieser Stand ist nicht mehr in der Karenz, er wurde schon zurückgeholt oder endgültig gelöscht."
)
