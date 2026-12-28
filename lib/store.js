// Einfacher, persistenter JSON-Speicher (lokal, datenschutzfreundlich: alles bleibt auf diesem Host).
const fs = require('fs');
const path = require('path');
const ev = require('./export-verschluesselung');

class Store {
  // opts.key: 32-Byte-Datenschlüssel. Mit Schlüssel liegt die Datei verschlüsselt (AES-256-GCM) auf der Platte;
  // eine noch unverschlüsselte Altdatei wird gelesen und beim nächsten Speichern verschlüsselt (klartextGeladen).
  constructor(file, opts) {
    this.file = file;
    this.key = (opts && opts.key) || null;
    this.klartextGeladen = false;
    this.data = { users: [], surveys: [], responses: [], settings: {} };
    this.load();
  }

  load() {
    try {
      if (fs.existsSync(this.file)) {
        this.mtime = fs.statSync(this.file).mtimeMs;
        let roh = fs.readFileSync(this.file);
        if (ev.istRuheVerschluesselt(roh)) {
          if (!this.key) throw new Error('Datenspeicher ist verschlüsselt, aber es gibt keinen Datenschlüssel (DATA_KEY bzw. data/.data-key fehlt)');
          roh = ev.entschluessleRuhe(roh, this.key);
        } else this.klartextGeladen = true;
        const parsed = JSON.parse(roh.toString('utf8'));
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
    const inhalt = Buffer.from(JSON.stringify(this.data), 'utf8');
    // flush: erst auf der Platte, dann umbenennen (kein leerer Datenspeicher nach einem Stromausfall)
    fs.writeFileSync(tmp, this.key ? ev.verschluessleRuhe(inhalt, this.key) : inhalt, { mode: 0o600, flush: true });
    this.klartextGeladen = false;
    fs.renameSync(tmp, this.file);
    this.mtime = fs.statSync(this.file).mtimeMs;
  }
}

module.exports = Store;
