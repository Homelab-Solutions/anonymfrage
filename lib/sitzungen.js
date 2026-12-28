'use strict';
// Sitzungsspeicher in Dateien (statt im Arbeitsspeicher): Anmeldungen ueberstehen Neustarts,
// der Speicher waechst nicht unbegrenzt. Dateiname = SHA-256 der Sitzungs-ID (Modus 600).
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

module.exports = function erzeugeSpeicher(session, ordner, opts) {
  const o = opts || {};
  const maxDauer = o.maxDauer || 8 * 3600 * 1000;
  fs.mkdirSync(ordner, { recursive: true, mode: 0o700 });
  const datei = (sid) => path.join(ordner, crypto.createHash('sha256').update(String(sid)).digest('hex') + '.json');

  class DateiSpeicher extends session.Store {
    get(sid, cb) {
      fs.readFile(datei(sid), 'utf8', (err, text) => {
        if (err) return cb(err.code === 'ENOENT' ? null : err, null);
        let s;
        try { s = JSON.parse(text); } catch (e) { return cb(null, null); }
        if (!s || !s.__bis || s.__bis < Date.now()) { this.destroy(sid, () => {}); return cb(null, null); }
        delete s.__bis;
        cb(null, s);
      });
    }
    set(sid, sess, cb) {
      const bis = sess.cookie && sess.cookie.expires ? new Date(sess.cookie.expires).getTime() : Date.now() + maxDauer;
      const ziel = datei(sid);
      const tmp = ziel + '.' + crypto.randomBytes(6).toString('hex') + '.tmp'; // eindeutig: mehrere Anfragen derselben Sitzung gleichzeitig
      fs.writeFile(tmp, JSON.stringify(Object.assign({}, sess, { __bis: bis })), { mode: 0o600 }, (err) => {
        if (err) return fs.unlink(tmp, () => cb && cb(err));
        fs.rename(tmp, ziel, (e) => cb && cb(e || null));
      });
    }
    // Nur die Gültigkeit verlängern: eine inzwischen beendete Sitzung bleibt beendet, neuere Inhalte bleiben erhalten.
    touch(sid, sess, cb) {
      this.get(sid, (err, aktuell) => {
        if (err || !aktuell) return cb && cb(err || null);
        aktuell.cookie = sess.cookie;
        this.set(sid, aktuell, cb);
      });
    }
    destroy(sid, cb) { fs.unlink(datei(sid), () => cb && cb(null)); }
    aufraeumen() {
      let n = 0;
      for (const f of fs.readdirSync(ordner)) {
        const p = path.join(ordner, f);
        if (/\.tmp$/.test(f)) { // Reste eines abgebrochenen Schreibvorgangs
          try { if (Date.now() - fs.statSync(p).mtimeMs > 3600 * 1000) fs.unlinkSync(p); } catch (e) { /* egal */ }
          continue;
        }
        if (!/^[0-9a-f]{64}\.json$/.test(f)) continue;
        try {
          const s = JSON.parse(fs.readFileSync(p, 'utf8'));
          if (!s.__bis || s.__bis < Date.now()) { fs.unlinkSync(p); n++; }
        } catch (e) { try { fs.unlinkSync(p); n++; } catch (x) { /* egal */ } }
      }
      return n;
    }
  }
  const speicher = new DateiSpeicher();
  const t = setInterval(() => { try { speicher.aufraeumen(); } catch (e) { /* naechster Lauf */ } }, 3600 * 1000);
  t.unref();
  return speicher;
};
