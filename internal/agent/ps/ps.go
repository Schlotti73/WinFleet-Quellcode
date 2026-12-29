// Package ps enthält die PowerShell-Skripte des Agents. Sie stecken per
// go:embed in der Agent-Datei; der Runner entpackt sie in die geschützte
// Ablage und prüft sie vor jedem Lauf gegen diese eingebettete Fassung.
//
// Regeln für Skripte: siehe Skill winfleet-powershell. Kurz: Parameter nur als
// JSON über stdin, genau ein JSON-Dokument auf stdout, kein
// Invoke-Expression, keine Downloads.
package ps

import "embed"

//go:embed *.ps1 lib/*.ps1
var FS embed.FS

// Namen der Skripte.
const (
	SelfTest  = "selftest.ps1"
	Inventory = "inventory.ps1"
	Upgrade   = "upgrade.ps1"
	WUScan    = "wu-scan.ps1"
	WUInstall = "wu-install.ps1"
	Search    = "search.ps1"
	Versions  = "versions.ps1"
	Install   = "install.ps1"
	Uninstall = "uninstall.ps1"
	Defender  = "defender.ps1"
	HyperV    = "hyperv.ps1"
)
