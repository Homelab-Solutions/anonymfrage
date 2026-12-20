'use strict';
// 2FA (TOTP): Geheimnis verschlüsselt im Benutzereintrag; Schlüssel aus SESSION_SECRET oder aus data/.totp-key (600).
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const totp = require('./totp');

function erzeuge(store, dataDir) {
  let key;
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16) {
    key = crypto.createHash('sha256').update(process.env.SESSION_SECRET + 'totp-v1').digest();
  } else {
    const f = path.join(dataDir, '.totp-key');
    fs.mkdirSync(dataDir, { recursive: true });
    if (!fs.existsSync(f)) fs.writeFileSync(f, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
    key = Buffer.from(fs.readFileSync(f, 'utf8').trim(), 'hex');
  }
  const enc = (text) => {
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv);
    const data = Buffer.concat([c.update(text, 'utf8'), c.final()]);
    return [iv, c.getAuthTag(), data].map((b) => b.toString('base64')).join(':');
  };
  const dec = (p) => {
    const [iv, tag, data] = String(p || '').split(':').map((x) => Buffer.from(x || '', 'base64'));
    const d = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    d.setAuthTag(tag);
    return Buffer.concat([d.update(data), d.final()]).toString('utf8');
  };
  return {
    totp,
    aktiv: (u) => !!(u && u.totp && u.totp.on),
    erzwungen: () => !!(store.data.settings && store.data.settings.require2fa),
    pruefe(u, eingabe) {
      if (!u.totp || !u.totp.on) return false;
      const text = String(eingabe || '').trim();
      let geheimnis;
      try { geheimnis = dec(u.totp.secretEnc); } catch (e) { return false; }
      const z = totp.pruefeCode(geheimnis, text, u.totp.counter || 0);
      if (z !== null) { u.totp.counter = z; store.save(); return true; }
      const rest = totp.verbrauche(u.totp.recovery || [], text);
      if (rest) { u.totp.recovery = rest; store.save(); return true; }
      return false;
    },
    aktiviere(u, geheimnis, code) {
      const z = totp.pruefeCode(geheimnis, code);
      if (z === null) return null;
      const r = totp.neueWiederherstellungscodes();
      u.totp = { on: true, secretEnc: enc(geheimnis), counter: z, recovery: r.hashes };
      store.save();
      return r.klar;
    },
    ausschalten(u) { delete u.totp; store.save(); },
    restCodes: (u) => (u && u.totp && Array.isArray(u.totp.recovery) ? u.totp.recovery.length : 0),
    neueCodes(u) {
      const r = totp.neueWiederherstellungscodes();
      u.totp.recovery = r.hashes;
      store.save();
      return r.klar;
    },
  };
}

module.exports = { erzeuge };
