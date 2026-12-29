-- M4: Installationstyp je Inventareintrag (msi, exe, msix, ...). MSIX-Pakete
-- kann winget als SYSTEM nicht aktualisieren; die Oberfläche zeigt sie als
-- eigenen Zustand. Leer bei älteren Agents.

ALTER TABLE inventory ADD COLUMN installer_type TEXT NOT NULL DEFAULT '';
