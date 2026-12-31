# Changelog

## 1.5.0 - 2026-12-30

- Neu: **Schutz gegen Suchläufe und Rateversuche** – typische Angriffswege und viele Fehlanmeldungen bzw. falsche Umfrage-Passwörter sperren die öffentliche Adresse vorübergehend (interne Netze nie; Adressen nur im Arbeitsspeicher, nie im Protokoll). Zeitlimits gegen langsame Verbindungen.
- Neu: Gesamtgrenze für Registrierungen je Stunde (Standard 10), in der Verwaltung einstellbar.

## 1.4.1 - 2026-12-26
Fehlerbehebungen; das Image gibt es jetzt für zwei Architekturen:
- **Image für amd64 und arm64** (z. B. Raspberry Pi 4/5 mit 64-Bit-System). Docker wählt automatisch das passende.
- **Notfall-Werkzeug repariert:** `node lib/passwort-zuruecksetzen.js` scheiterte seit 1.4.0 am verschlüsselten Datenspeicher.
- **Druckansicht repariert:** Seit 1.4.0 fehlten im Ausdruck die Beschriftungen der Balken und alle Bewertungsfragen.
- **Umleitungsschleife behoben:** Konten mit vorläufigem Passwort kamen nicht mehr herein, wenn 2FA für alle verlangt wird.
- **Sicherheit:** 2FA-Codes ließen sich mit bekanntem Passwort durch wiederholtes Anmelden unbegrenzt raten; die Sperre greift jetzt über Anmeldungen hinweg.
- **Sicherheit:** Die Prüfung der Formular-Herkunft (CSRF) war wirkungslos, weil Browser wegen `no-referrer` immer `null` sendeten. Jetzt wird die echte Herkunft geprüft; der Umfrage-Link geht weiterhin nie an fremde Seiten.
- **Sicherheit:** Seiten mit Passwörtern und Codes werden vom Browser nicht mehr zwischengespeichert.
- Fehlt der Datenschlüssel, wird kein neuer, nutzloser erzeugt; die App nennt den Fehler und den Weg zur Wiederherstellung.
- Export: Mehrere Fragen mit gleichem Text (oder „Datum“) überschrieben sich in der CSV-Datei; Trennzeichen in Fragetexten verschoben Spalten. Schutz vor Formeln in Tabellenprogrammen ergänzt.
- Sicherung: Häufige Neustarts verdrängten ältere Tagesstände; es entsteht jetzt wirklich eine je Tag. Verständliche Meldung, wenn der Schlüssel nicht passt; `DATA_KEY` hat auch beim Zurückspielen Vorrang.
- 2FA: Wiederherstellungscodes gelten auch, wenn das 2FA-Geheimnis nicht mehr lesbar ist; ein später gesetztes `SESSION_SECRET` macht bestehende 2FA nicht mehr ungültig. Codes mit Buchstaben lassen sich am Telefon eingeben.
- Umfrage erstellen: Ende stimmt auch über die Zeitumstellung hinweg; ein zu kurzes, wieder ausgeblendetes eigenes Passwort blockierte das Absenden ohne Meldung.
- Der Hinweis „admin/admin“ erscheint nur noch, wenn dieser Zugang wirklich gilt.
- Sitzungen: gleichzeitige Anfragen beschädigen die Sitzungsdatei nicht mehr, Abmelden wird nicht mehr rückgängig gemacht.
- Zu große oder fehlerhafte Anfragen melden sich verständlich statt als interner Fehler. Der Container beendet sich bei `docker stop` sofort.

## 1.4.0 - 2026-12-25
- Neu: **Export, Verschlüsselung, 2FA-Hinweis** (Standard der AppFactory). Verwaltung → „Export und Schlüssel“: Beim Einrichten entstehen ein Entschlüsselungsschlüssel und 12 zufällige Wiederherstellungs-Wörter (einmal angezeigt, zum Ausdrucken; die Wörter müssen zur Kontrolle abgeschrieben werden). Der Hersteller hat keine Kopie.
- Neu: **Vollständiger Export** als ZIP mit AES-256 (Passwort = Schlüssel; öffnet mit 7-Zip, WinZip, Keka): Konten (ohne Passwort-Prüfwerte und 2FA-Geheimnisse), Umfragen, alle Antworten als CSV und JSON, `LIESMICH.txt`. Nur für Administratoren, mit 2FA-Code wenn eingerichtet, mit Begrenzung der Fehlversuche und Protokolleintrag (`data/audit.log`, ohne Geheimnisse). Funktioniert immer, ohne Sperren.
- Neu: Schlüssel zurückholen oder neu setzen mit den 12 Wörtern.
- Neu: Der Datenspeicher (`store.json`) liegt **verschlüsselt** auf der Platte (AES-256-GCM, Schlüssel aus `DATA_KEY` oder `data/.data-key`). Ein vorhandener Klartext-Bestand wird beim Start automatisch verschlüsselt.
- Neu: **Versiegelte Sicherungen**: Sobald der Schlüssel eingerichtet ist, sind die Schlüsseldateien in Sicherungen nur mit den 12 Wörtern lesbar (`node lib/sicherung.js wiederherstellen <datei> --woerter "…"`).
- Neu: Solange die 2FA nicht eingerichtet ist, zeigt jede Seite einen dauerhaften Hinweis mit Risiko und Verantwortung.
- Grenze: Wer den laufenden Server vollständig übernimmt, kann lesen, was die App lesen kann.

## 1.3.0 - 2026-12-20
- Sicherheit: Beschädigte `store.json` wird nicht mehr durch einen leeren Speicher ersetzt (vorher Datenverlust und neues Konto admin/admin); die App startet dann nicht und nennt den Weg zur Wiederherstellung.
- Sicherheit: Passwortwechsel oder Zurücksetzen beendet alle anderen Sitzungen des Kontos.
- Sicherheit: Registrierung ist ohne Einstellung aus (vorher an); Registrierung mit Begrenzung je Adresse, verstecktem Feld und strengerem Benutzernamen.
- Sicherheit: Anmeldung zusätzlich je Adresse begrenzt, gleiche Rechenzeit für unbekannte Namen, Begrenzung auch beim Passwortwechsel und bei 2FA-Aktionen; Antworten je Umfrage begrenzt (300/Minute, höchstens 50 000).
- Sicherheit: Fehlermeldung der Passwortseite nicht mehr per Link frei einschleusbar; Proxy-Vertrauen nur für lokale Netze (`TRUST_PROXY`), Cookies `secure` bei https, zusätzliche Header (Permissions-Policy, COOP); Datendateien mit Modus 600.
- Anmeldungen bleiben über Neustarts und Updates erhalten (Sitzungen in Dateien, Geheimnis unter `data/.session-secret`); vorher lagen sie im Arbeitsspeicher.
- Verwaltung: Passwort eines Kontos zurücksetzen (vorläufiges Passwort, Wechsel erzwungen) und Konto löschen; Sicherung per Knopf.
- 2FA: neue Wiederherstellungscodes erzeugen (Passwort + App-Code), Anzeige der übrigen Codes, Schlüssel in Vierergruppen.
- Sicherung: täglich automatisch (14 bleiben), `node lib/sicherung.js erstellen|liste|wiederherstellen`.
- Neues Design mit fünf Varianten (Automatisch, Hell, Dunkel, Tinte, Kreide), Serifen-Überschriften, Bedienelemente mindestens 44 px, App-Icon als Favicon; Datumsangaben immer deutsch.
- Schneller: Kompression (gzip) und lange Zwischenspeicherung versionierter Dateien (Startseite samt Stil und Skript 11,7 → 5,5 kB), Passwortprüfung blockiert den Server nicht mehr.
- README neu, Bilder erneuert.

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
