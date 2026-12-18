# Changelog

## 1.2.1 - 2026-12-18
- Umbenannt in Anonymfrage (Ordner, Container, Image, Unraid-Vorlage). Startseite und Titel allgemein formuliert.
- Sicherheit: Beim Anlegen einer Umfrage werden reservierte Feldnamen (`__proto__`, `constructor`, `prototype`) nicht mehr ausgewertet (Prototype Pollution behoben); Fragen werden in einer Karte ohne Prototyp gesammelt.
- Tests in `test/` ergänzt.

## 1.2.0 - 2026-12-18
- Erstzugang admin/admin (oder `ADMIN_USER`/`ADMIN_PASSWORD`) mit erzwungenem Passwortwechsel bei der ersten Anmeldung; Hinweis auf der Anmeldeseite, solange der Standard gilt.
- Neue Seite „Passwort ändern“ (Konto) und „Passwort vergessen“ mit Anleitung zur lokalen Wiederherstellung (`node lib/passwort-zuruecksetzen.js <name>`, danach Container neu starten).
- Passwortfelder mit Auge-Symbol (anzeigen/verbergen).

## 1.1.0 - 2026-12-18

- Neu: Zwei-Faktor-Anmeldung (2FA) mit Authenticator-App (TOTP), QR-Code, einmaligen Wiederherstellungscodes und Notfall-Zurücksetzen durch den Administrator.
- Neue Verwaltungsseite für Administratoren: Registrierung ein- und ausschalten, Benutzer von Hand anlegen, 2FA für alle verlangen oder einzeln zurücksetzen.

## 1.0.3 - 2026-12-16

- Support-Adresse info@mildenberger.ms in der README ergänzt.

## 1.0.2 - 2026-12-16

- Image-Bau: Basis-Image kommt aus dem Spiegel mirror.gcr.io, weil die Anmeldung bei Docker Hub auf GitHub scheiterte.

## 1.0.1 - 2026-12-16

- Container-Image und Unraid-Vorlage.
