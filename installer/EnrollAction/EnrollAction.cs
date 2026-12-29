// Beitrittsdaten aus dem MSI in die Registry, ohne das Token preiszugeben.
//
// Windows Installer schreibt Werte aus der Registry-Tabelle mit ihrem Inhalt ins
// ausführliche Log (RegAddValue), auch wenn die Eigenschaft in MsiHiddenProperties
// steht. Deshalb schreibt diese Aktion die Daten selbst: Sie bekommt SERVER, CAFP
// und TOKEN über CustomActionData (Aktion mit HideTarget, Eigenschaft versteckt),
// prüft sie und legt den Schlüssel mit Rechten nur für SYSTEM und Administratoren an.
// Werte erscheinen nie in Log, Fehlermeldung oder Befehlszeile.
using System;
using System.Security.AccessControl;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using WixToolset.Dtf.WindowsInstaller;

namespace WinFleet.Installer
{
    public static class EnrollAction
    {
        // Gleicher Schlüssel wie internal/agent/enrollreg.KeyPath.
        private const string KeyPath = @"SOFTWARE\WinFleet\Enroll";

        // Geschützt, ohne Vererbung: Vollzugriff nur für SYSTEM und Administratoren.
        private const string Sddl = "D:P(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)";

        private static readonly Regex Fingerprint = new Regex("^[0-9a-fA-F]{64}$");
        private static readonly Regex Token = new Regex("^[A-Za-z2-7]{20,128}$");

        [CustomAction]
        public static ActionResult WriteEnrollData(Session session)
        {
            try
            {
                var data = session.CustomActionData;
                string server = Get(data, "SERVER");
                string fp = Get(data, "CAFP");
                string token = Get(data, "TOKEN");

                // Fehlermeldungen nennen nie einen Wert.
                Uri uri;
                if (!Uri.TryCreate(server, UriKind.Absolute, out uri) || uri.Scheme != Uri.UriSchemeHttps)
                {
                    session.Log("WinFleet: SERVER ist keine https-Adresse.");
                    return ActionResult.Failure;
                }
                if (!Fingerprint.IsMatch(fp))
                {
                    session.Log("WinFleet: CAFP ist kein SHA-256-Fingerabdruck (64 Hex-Zeichen).");
                    return ActionResult.Failure;
                }
                if (!Token.IsMatch(token))
                {
                    session.Log("WinFleet: TOKEN hat nicht das erwartete Format.");
                    return ActionResult.Failure;
                }

                var security = new RegistrySecurity();
                security.SetSecurityDescriptorSddlForm(Sddl);
                using (var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                {
                    // Ein alter Schlüssel könnte andere Rechte tragen: neu anlegen.
                    hklm.DeleteSubKeyTree(KeyPath, false);
                    using (var key = hklm.CreateSubKey(KeyPath, RegistryKeyPermissionCheck.ReadWriteSubTree, security))
                    {
                        key.SetValue("Server", server, RegistryValueKind.String);
                        key.SetValue("CAFingerprint", fp.ToLowerInvariant(), RegistryValueKind.String);
                        key.SetValue("Token", token, RegistryValueKind.String);
                    }
                }
                session.Log("WinFleet: Beitrittsdaten hinterlegt.");
                return ActionResult.Success;
            }
            catch (Exception e)
            {
                // Nur der Typ: Auch Meldungen fremder Ausnahmen sollen keinen Wert tragen können.
                session.Log("WinFleet: Beitrittsdaten nicht hinterlegt (" + e.GetType().FullName + ").");
                return ActionResult.Failure;
            }
        }

        // Rücknahme bei einer abgebrochenen Installation.
        [CustomAction]
        public static ActionResult RemoveEnrollData(Session session)
        {
            try
            {
                using (var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                {
                    hklm.DeleteSubKeyTree(KeyPath, false);
                }
                session.Log("WinFleet: Beitrittsdaten entfernt.");
            }
            catch (Exception e)
            {
                session.Log("WinFleet: Beitrittsdaten nicht entfernt (" + e.GetType().FullName + ").");
            }
            return ActionResult.Success;
        }

        private static string Get(CustomActionData data, string name)
        {
            string v;
            return data.TryGetValue(name, out v) && v != null ? v.Trim() : "";
        }
    }
}
