# Anonymfrage

Anonymfrage ist eine Umfrage-App mit anonymen Antworten (Node.js, Express). Antworten werden anonym gespeichert; es gibt kein Tracking.

![Meine Umfragen](docs/screenshots/01-meine-umfragen.png)

## Was das Tool tut
- Konten: Registrierung und Anmeldung. Beim allerersten Start entsteht genau ein Admin-Konto mit zufälligem Einmal-Passwort; es steht nur dieses eine Mal im Anwendungslog.
- Umfragen erstellen und verwalten. Ergebnisse und Verwaltung sieht nur der Ersteller einer Umfrage.
- Teilnahme per schwer erratbarem Link und Umfrage-Passwort. Jede Umfrage bekommt ein Passwort (zufällig erzeugt oder selbst gewählt); es wird nur als Hash gespeichert.
- Zeitfenster mit Status (noch nicht gestartet, aktiv, abgelaufen) und Pflichtfeld-Prüfung.
- Anonymität: Antworten werden nur mit der Umfrage-ID, den Antworten und dem Tagesdatum gespeichert (keine Uhrzeit). IP-Adressen, User-Agents oder Sitzungs-IDs von Teilnehmenden werden nicht gespeichert; das Zugriffslog enthält nur Methode, Route (ohne Umfrage-Link) und Status. Nach der Passworteingabe setzt der Server ein technisch notwendiges Sitzungs-Cookie, das nicht mit der Antwort verknüpft ist.
- Ergebnisse als Balkendiagramm mit Prozentwerten, CSV-Export, Umfrage vorzeitig beenden, Link per Klick kopieren, Dunkelmodus, Handy-Ansicht und Druckansicht.
- Sicherheit: Anmelde- und Passwort-Fehlversuche werden begrenzt, Schutz vor fremden Formularen (CSRF), Content-Security-Policy ohne Inline-Skripte, neue Sitzungs-ID nach der Anmeldung.

## Screenshots

| Ansicht | Beschreibung |
|---|---|
| ![Meine Umfragen](docs/screenshots/01-meine-umfragen.png) | Übersicht eigener Umfragen mit Status (aktiv, noch nicht gestartet, abgelaufen), Laufzeit und Anzahl Antworten. |
| ![Umfrage erstellen](docs/screenshots/02-umfrage-erstellen.png) | Umfrage anlegen: Fragen hinzufügen, verschieben und als Pflichtfeld markieren (Einfachauswahl, Mehrfachauswahl, Dropdown, Bewertung 1–10, Freitext). |
| ![Teilnahme](docs/screenshots/03-teilnahme.png) | Teilnahme nach Eingabe des Umfrage-Passworts, mit Mehrfachauswahl, Dropdown und Bewertungsskala. |
| ![Ergebnisse](docs/screenshots/04-ergebnisse.png) | Ergebnisse als Balkendiagramme mit Anzahl und Prozent, CSV-Export und Druckansicht; nur für den Ersteller sichtbar. |
| ![Verwalten](docs/screenshots/05-verwalten.png) | Verwaltung einer Umfrage: Teilnahme-Link kopieren, Umfrage vorzeitig beenden oder löschen, Fragen im Überblick. |
| ![Dunkelmodus](docs/screenshots/06-dunkelmodus.png) | Ergebnisse einer abgelaufenen Umfrage im Dunkelmodus (folgt der Systemeinstellung). |

Die Screenshots zeigen eine eigens angelegte Demo-Instanz mit erfundenen Beispieldaten (Konto, Umfragen und Antworten); die Adresse `umfrage.example` ist ein Platzhalter.

## Bedienung

1. Konto erstellen (**Registrieren**) und anmelden.
2. **Neue Umfrage**: Titel, Zeitfenster und Fragen festlegen. Das Umfrage-Passwort wird automatisch erzeugt oder selbst gewählt.
3. Nach dem Erstellen werden der teilbare Link und das Passwort **einmalig** angezeigt. Beides notieren und weitergeben.
4. Teilnehmende öffnen den Link, geben das Passwort ein und senden ihre Antworten ab.
5. Unter **Meine Umfragen → Ergebnisse** siehst du die Auswertung (Aktualisierung alle 10 Sekunden). **Verwalten** zeigt die Details, dort kannst du die Umfrage auch löschen.

## Erster Start und Zugang

Beim allerersten Start entsteht ein Admin-Konto mit zufälligem Einmal-Passwort, das nur dieses eine Mal im Anwendungslog steht (`docker compose logs`). Ändere das Passwort oder lege eigene Konten an.

## Daten und Backup

Alle Daten liegen in `data/store.json` (im Container `/app/data`). Sichere diese Datei bzw. das Volume `./data`.

## Update und Fehlersuche

- Update: neuen Stand einspielen, dann `docker compose up -d --build`.
- Anmeldungen nach Neustart ungültig: `SESSION_SECRET` in der `.env` setzen (sonst wird bei jedem Start ein neues erzeugt).
- Seite nicht erreichbar: `docker compose ps` prüfen und den Port 3009 freihalten.

## Starten
```bash
npm install
npm start
```
Das Tool lauscht standardmäßig auf Port 3009 (`PORT` ändert das). Die Daten liegen in `data/store.json` und werden beim ersten Start angelegt. Dieser Ordner gehört nicht ins Repository.

## Konfiguration (Umgebungsvariablen)
| Variable | Bedeutung |
|---|---|
| `PORT` | Port des Servers (Standard 3009) |
| `ALLOW_REGISTRATION` | `false` schaltet die Selbstregistrierung ab (Standard `true`) |
| `DATA_DIR` | Ordner der Datendatei (Standard `./data`) |
| `SESSION_SECRET` | Geheimnis für Sitzungen. Ohne Wert wird bei jedem Start ein zufälliges verwendet, dann sind Anmeldungen nach einem Neustart ungültig. Nie ins Repository schreiben. |

## Tests
```bash
npm test
```

## Container
Ein `Dockerfile` liegt bei (Port 3009, mit Healthcheck auf `/healthz`). Die Daten liegen im Container unter `/app/data`; für Persistenz muss dieser Pfad als Volume eingebunden werden.

## Download

Über **Code → Download ZIP** oder unter **Releases** auf GitHub.

## Lizenz

MIT-Lizenz, siehe die Datei `LICENSE` im Projekt.

---

## English summary

A local, privacy-focused survey tool (Node.js/Express): create surveys with several question types, share them via a password-protected link and see live bar-chart results. Answers are stored anonymously. Start with `docker compose up -d` (port 3009).

## Container-Image und Unraid

Image: `ghcr.io/homelab-solutions/anonymfrage`, Daten unter `/app/data`, Unraid-Vorlage: `templates/anonymfrage.xml`.
Das einmalige Passwort für `admin` steht beim ersten Start im Container-Log.

## Support

E-Mail: info@mildenberger.ms

## Zwei-Faktor-Anmeldung (2FA)

Jedes Konto kann 2FA mit einer Authenticator-App (TOTP, z. B. Aegis, Google oder Microsoft Authenticator) einschalten: in den Einstellungen bzw. im Konto „2FA einrichten“, QR-Code scannen, Code bestätigen. Dabei werden einmalig acht Wiederherstellungscodes angezeigt (jeder gilt einmal, bitte notieren). Verliert jemand Telefon und Wiederherstellungscodes, setzt der Administrator 2FA unter „Verwaltung“ zurück. Dort lassen sich auch die Registrierung ein- und ausschalten und Benutzer von Hand anlegen.
