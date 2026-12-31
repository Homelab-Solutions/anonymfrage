# Anonymfrage

Anonymfrage ist eine kleine, selbst gehostete Umfrage-App. Du legst eine Umfrage an, gibst Link und Passwort weiter und siehst die Ergebnisse live als Balkendiagramm. Antworten werden **anonym** gespeichert: ohne Konto, IP-Adresse, Gerät oder Uhrzeit, nur mit dem Tagesdatum. Kein Tracking, keine externe Datenbank.

![Anonymfrage](docs/screenshots/titelbild-anonymfrage.png)
## Funktionen

- Fragetypen: Einfachauswahl, Mehrfachauswahl, Dropdown, Bewertung 1–10, Freitext; Pflichtfragen
- Zeitfenster (Start/Ende), vorzeitig beenden, löschen
- Teilnahme per schwer erratbarem Link **und** Umfrage-Passwort (zufällig oder selbst gewählt, nur als Hash gespeichert)
- Ergebnisse nur für den Ersteller: Balkendiagramme, Durchschnitt, Freitexte, CSV-Export, Druckansicht
- Konten mit Erstzugang `admin`/`admin` (Wechsel erzwungen), Zwei-Faktor-Anmeldung (TOTP) mit QR-Code und Wiederherstellungscodes
- Verwaltung: Registrierung ein/aus (Standard aus), Benutzer anlegen, Passwort zurücksetzen, Konto löschen, 2FA für alle verlangen oder einzeln zurücksetzen
- Tägliche automatische Sicherung, Wiederherstellung per Befehl
- Fünf Designs: Automatisch, Hell, Dunkel, Tinte, Kreide (Auswahl unten auf jeder Seite, im Browser gemerkt); Handy-tauglich

## Schnellstart (Docker)

```bash
docker run -d --name anonymfrage --restart unless-stopped -p 3009:3009 -v ./data:/app/data ghcr.io/homelab-solutions/anonymfrage:latest
```

Dann `http://<server>:3009` öffnen und mit **admin / admin** anmelden. Das Passwort muss sofort geändert werden. Danach unter **2FA** die Zwei-Faktor-Anmeldung einrichten (empfohlen).

Das Image läuft auf `linux/amd64` und `linux/arm64` (z. B. Raspberry Pi mit 64-Bit-System); Docker wählt automatisch das passende.

Mit Compose: `docker compose up -d` im Projektordner (baut das Image aus dem `Dockerfile`).

## Einstellungen (Umgebungsvariablen)

| Variable | Standard | Bedeutung |
|---|---|---|
| `PORT` | `3009` | Port der Weboberfläche |
| `DATA_DIR` | `/app/data` | Datenordner |
| `ALLOW_REGISTRATION` | `false` | Selbstregistrierung beim ersten Start; danach schaltet der Admin sie unter **Verwaltung** um |
| `ADMIN_USER` / `ADMIN_PASSWORD` | `admin` / `admin` | Erstzugang beim allerersten Start (Wechsel wird erzwungen) |
| `SESSION_SECRET` | leer | Optional. Leer = die App erzeugt ein Geheimnis und speichert es unter `data/.session-secret` |
| `TRUST_PROXY` | lokale Netze | Welche Proxys `X-Forwarded-*` setzen dürfen (für `https`-Links und sichere Cookies). `false` = keinem |
| `HINTER_PROXY` | `1` | `0` = `X-Forwarded-For` eines internen Proxys für den Angriffsschutz nicht auswerten |
| `DATA_KEY` | leer | Optional: Datenschlüssel (64 Hex-Zeichen). Leer = die App erzeugt `data/.data-key` |
| `PUID` / `PGID` | `99` / `100` | Benutzer und Gruppe, unter denen die App läuft und denen der Datenordner gehört |

In der Oberfläche (Admin → **Verwaltung**): Registrierung, 2FA-Pflicht, Benutzer, Sicherung.

## Schutz gegen Angriffe

Öffentliche Adressen, die typische Angriffswege abfragen oder oft falsche Passwörter probieren, werden vorübergehend gesperrt (interne Netze nie). Adressen stehen nur im Arbeitsspeicher. Entsperren: Adresse in `data/entsperren.txt` schreiben oder Container neu starten. Die Zahl neuer Registrierungen je Stunde stellt der Admin unter **Verwaltung** ein.

## Export, Schlüssel und Verschlüsselung

- **Einrichten:** Verwaltung → „Export und Schlüssel“ → „Schlüssel einrichten“. Du erhältst einen Entschlüsselungsschlüssel und 12 Wiederherstellungs-Wörter (einmal angezeigt, bitte ausdrucken). Der Hersteller hat keine Kopie und keine Hintertür.
- **Export:** „Alles exportieren“ erzeugt eine ZIP-Datei mit AES-256 (Passwort = Schlüssel) mit allen Konten, Umfragen und Antworten als CSV und JSON plus `LIESMICH.txt`. Öffnen mit 7-Zip, WinZip, Keka oder The Unarchiver (nicht mit dem Windows-Explorer). Der Export geht immer, auch bei Problemen mit anderen Funktionen.
- **Schlüssel verloren:** Mit den 12 Wörtern lässt er sich anzeigen oder neu setzen. Sind Schlüssel **und** Wörter verloren, ist eine alte Exportdatei nicht mehr zu öffnen; ein neuer Export aus dem laufenden System geht weiterhin.
- **Verschlüsselung:** Der Datenspeicher liegt verschlüsselt (AES-256-GCM) auf der Platte; Schlüssel aus `DATA_KEY` (64 Hex-Zeichen) oder `data/.data-key`. Sicherungen enthalten die Schlüsseldateien nur versiegelt (Öffnen mit den 12 Wörtern). Grenze: Wer den laufenden Server übernimmt, kann lesen, was die App lesen kann.

## Betrieb als Container

- **Daten:** alles liegt im Datenordner (`/app/data`): `store.json` (Konten, Umfragen, Antworten), `.totp-key` (Schlüssel für 2FA), `.session-secret`, `sitzungen/`, `sicherungen/`. Den Ordner als Volume einbinden.
- **Update:** neues Image ziehen und Container neu anlegen (`docker compose pull && docker compose up -d` bzw. bei Unraid „Update“). Daten und Anmeldungen bleiben erhalten.
- **Sicherung:** täglich automatisch nach `data/sicherungen/` (die letzten 14 bleiben), zusätzlich per Knopf in der Verwaltung oder per Befehl:
  ```bash
  docker exec anonymfrage node lib/sicherung.js erstellen
  docker exec anonymfrage node lib/sicherung.js liste
  ```
  Für eine Sicherung außerhalb des Servers den ganzen Datenordner kopieren.
- **Wiederherstellen:**
  ```bash
  docker exec anonymfrage node lib/sicherung.js wiederherstellen sicherung-JJJJMMTT-HHMMSS.json
  docker restart anonymfrage
  ```
  Der Stand vor dem Zurückspielen bleibt als eigene Sicherung erhalten. Fehlen die Schlüsseldateien (z. B. auf einem neuen Server), gehören die 12 Wörter dazu: `… wiederherstellen <datei> --woerter "wort1 … wort12"`.
- **App startet nicht:** Ist `store.json` beschädigt oder fehlt der Datenschlüssel, startet die App bewusst nicht (statt leer neu anzufangen). `docker exec` geht dann nicht; stattdessen den Container stoppen und mit demselben Datenordner einmalig ausführen:
  ```bash
  docker stop anonymfrage
  docker run --rm -v ./data:/app/data ghcr.io/homelab-solutions/anonymfrage:latest node lib/sicherung.js wiederherstellen sicherung-JJJJMMTT-HHMMSS.json --woerter "wort1 … wort12"
  docker start anonymfrage
  ```
  Bei nicht versiegelten Sicherungen entfällt `--woerter`.
- **Passwort vergessen:** Benutzer wenden sich an den Admin (Verwaltung → „Passwort zurücksetzen“). Für das Admin-Konto selbst:
  ```bash
  docker exec anonymfrage node lib/passwort-zuruecksetzen.js admin
  docker restart anonymfrage
  ```
  Sofort neu starten (bis dahin speichert die App nichts mehr). Danach mit `admin`/`admin` anmelden und ein neues Passwort wählen. Verlorene 2FA eines Kontos setzt der Admin in der Verwaltung zurück.
- **Hinter einem Reverse-Proxy:** funktioniert ohne Einstellung, wenn der Proxy im lokalen Netz läuft. Die App sendet keine E-Mails.
- **Unraid:** Vorlage `templates/anonymfrage.xml`, Image `ghcr.io/homelab-solutions/anonymfrage`.

## Datenschutz

Gespeichert wird je Antwort nur: Umfrage, Antworten, Tagesdatum. Das Zugriffslog enthält nur Methode, Pfad (ohne Umfrage-Link) und Status. Teilnehmende bekommen nach der Passworteingabe ein technisch notwendiges Sitzungs-Cookie, das nicht mit der Antwort verknüpft ist. Für die Begrenzung von Anmelde- und Registrierungsversuchen wird die Adresse kurz im Arbeitsspeicher gezählt (nie gespeichert, nie bei der Teilnahme). Mehrfachteilnahmen werden bewusst nicht verhindert.

## Bilder

| Ansicht | Beschreibung |
|---|---|
| ![Anmeldung](docs/screenshots/00-anmeldung.png) | Anmeldung (Passwortfeld mit Auge-Symbol, „Passwort vergessen“) |
| ![Meine Umfragen](docs/screenshots/01-meine-umfragen.png) | Eigene Umfragen mit Status, Laufzeit und Antworten |
| ![Umfrage erstellen](docs/screenshots/02-umfrage-erstellen.png) | Neue Umfrage mit Zeitfenster, Passwort und Fragen |
| ![Teilnahme](docs/screenshots/03-teilnahme.png) | Teilnahme mit Fortschrittsanzeige |
| ![Ergebnisse](docs/screenshots/04-ergebnisse.png) | Ergebnisse als Balkendiagramm |
| ![Verwalten](docs/screenshots/05-verwalten.png) | Umfrage verwalten: Link, beenden, löschen |
| ![Dunkel](docs/screenshots/06-dunkel.png) | Design „Dunkel“ |
| ![Verwaltung](docs/screenshots/07-verwaltung.png) | Verwaltung für Admins: Registrierung, 2FA-Pflicht, Benutzer, Sicherung |
| ![2FA](docs/screenshots/08-zwei-faktor.png) | Zwei-Faktor-Anmeldung |
| ![Tinte](docs/screenshots/09-design-tinte.png) | Design „Tinte“ |
| ![Kreide](docs/screenshots/10-design-kreide.png) | Design „Kreide“ |
| ![Telefon](docs/screenshots/11-telefon-teilnahme.png) | Teilnahme auf dem Telefon |
| ![Telefon](docs/screenshots/12-telefon-umfragen.png) | Umfragen auf dem Telefon |

Alle Bilder stammen aus einer Test-Instanz mit erfundenen Beispieldaten.

## Entwicklung

```bash
npm install
npm start        # http://localhost:3009
npm test
```

## Lizenz und Kontakt

MIT-Lizenz, siehe `LICENSE`. Kontakt: info@mildenberger.ms

---

**English:** Self-hosted survey app with anonymous answers (Node.js/Express, no database). Create a survey, share link and password, see live bar charts. First login `admin`/`admin` (change enforced), 2FA, daily backups, five themes. `docker run -p 3009:3009 -v ./data:/app/data ghcr.io/homelab-solutions/anonymfrage`.
