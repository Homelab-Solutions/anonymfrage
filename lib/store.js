// Einfacher, persistenter JSON-Speicher (lokal, datenschutzfreundlich: alles bleibt auf diesem Host).
const fs = require('fs');
const path = require('path');

class Store {
  constructor(file) {
    this.file = file;
    this.data = { users: [], surveys: [], responses: [], settings: {} };
    this.load();
  }

  load() {
    try {
      if (fs.existsSync(this.file)) {
        this.mtime = fs.statSync(this.file).mtimeMs;
        const parsed = JSON.parse(fs.readFileSync(this.file, 'utf8'));
        this.data = {
          users: Array.isArray(parsed.users) ? parsed.users : [],
          surveys: Array.isArray(parsed.surveys) ? parsed.surveys : [],
          responses: Array.isArray(parsed.responses) ? parsed.responses : [],
          settings: parsed.settings && typeof parsed.settings === 'object' ? parsed.settings : {}
        };
      }
    } catch (err) {
      // Defekte Datei NICHT durch einen leeren Speicher ersetzen (sonst Datenverlust und neues admin/admin-Konto).
      // Die App startet nicht; Abhilfe: Sicherung zurueckspielen (node lib/sicherung.js wiederherstellen <datei>).
      throw new Error('[store] Datenspeicher ' + this.file + ' ist beschaedigt und wird nicht ueberschrieben: ' + err.message);
    }
  }

  // Wurde die Datei von aussen geaendert (Wiederherstellung, Notfall-Werkzeug), nicht ueberschreiben.
  geaendertVonAussen() {
    try { return this.mtime !== undefined && fs.statSync(this.file).mtimeMs !== this.mtime; } catch (e) { return false; }
  }

  save() {
    if (this.geaendertVonAussen()) {
      const err = new Error('[store] Datenspeicher wurde von aussen geaendert (z. B. Wiederherstellung). Bitte die App neu starten.');
      if (this.beiFremdAenderung) this.beiFremdAenderung(err);
      throw err;
    }
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.data), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
    this.mtime = fs.statSync(this.file).mtimeMs;
  }
}

module.exports = Store;
