'use strict';
// Sicherung und Wiederherstellung des Datenbestands (store.json + Schluessel fuer 2FA und Sitzungen).
// Eine Sicherung ist eine einzelne JSON-Datei unter <DATA_DIR>/sicherungen/ (Modus 600).
// Kommandozeile (im Container):
//   node lib/sicherung.js erstellen
//   node lib/sicherung.js liste
//   node lib/sicherung.js wiederherstellen <dateiname>   (danach Container neu starten)
const fs = require('fs');
const path = require('path');

const DATEIEN = ['store.json', '.totp-key', '.session-secret'];
const NAME = /^sicherung-\d{8}-\d{6}(-\d+)?\.json$/;

function ordner(dataDir) { return path.join(dataDir, 'sicherungen'); }

function zeitstempel(d) {
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

function erstelle(dataDir, opts) {
  const o = opts || {};
  const inhalt = {};
  for (const f of DATEIEN) {
    try { inhalt[f] = fs.readFileSync(path.join(dataDir, f), 'utf8'); } catch (e) { /* fehlt */ }
  }
  if (!inhalt['store.json']) throw new Error('Keine store.json im Datenordner.');
  JSON.parse(inhalt['store.json']); // nur gueltige Daten sichern
  const ziel = ordner(dataDir);
  fs.mkdirSync(ziel, { recursive: true, mode: 0o700 });
  let name = `sicherung-${zeitstempel(new Date())}.json`;
  for (let i = 2; fs.existsSync(path.join(ziel, name)); i++) name = `sicherung-${zeitstempel(new Date())}-${i}.json`;
  fs.writeFileSync(path.join(ziel, name), JSON.stringify({ app: 'anonymfrage', version: 1, erstellt: new Date().toISOString(), dateien: inhalt }), { mode: 0o600 });
  if (o.behalten) raeumeAuf(dataDir, o.behalten);
  return name;
}

function liste(dataDir) {
  try { return fs.readdirSync(ordner(dataDir)).filter((f) => NAME.test(f)).sort(); } catch (e) { return []; }
}

function raeumeAuf(dataDir, behalten) {
  const alle = liste(dataDir);
  for (const f of alle.slice(0, Math.max(0, alle.length - behalten))) fs.unlinkSync(path.join(ordner(dataDir), f));
}

function stelleWiederHer(dataDir, name) {
  if (!NAME.test(String(name || ''))) throw new Error('Ungueltiger Dateiname (erwartet sicherung-JJJJMMTT-HHMMSS.json).');
  const daten = JSON.parse(fs.readFileSync(path.join(ordner(dataDir), name), 'utf8'));
  if (!daten || daten.app !== 'anonymfrage' || !daten.dateien || typeof daten.dateien['store.json'] !== 'string') throw new Error('Keine gueltige Anonymfrage-Sicherung.');
  const store = JSON.parse(daten.dateien['store.json']);
  if (!Array.isArray(store.users) || !Array.isArray(store.surveys)) throw new Error('Sicherung enthaelt keine gueltigen Daten.');
  const vorher = erstelle(dataDir); // aktueller Stand bleibt als eigene Sicherung erhalten
  for (const f of DATEIEN) {
    if (typeof daten.dateien[f] !== 'string') continue;
    const ziel = path.join(dataDir, f);
    fs.writeFileSync(ziel + '.tmp', daten.dateien[f], { mode: 0o600 });
    fs.renameSync(ziel + '.tmp', ziel);
  }
  return vorher;
}

module.exports = { erstelle, liste, stelleWiederHer, raeumeAuf, DATEIEN };

if (require.main === module) {
  const dataDir = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
  const [befehl, arg] = process.argv.slice(2);
  try {
    if (befehl === 'erstellen') console.log('Sicherung erstellt: ' + erstelle(dataDir));
    else if (befehl === 'liste') console.log(liste(dataDir).join('\n') || '(keine Sicherungen)');
    else if (befehl === 'wiederherstellen') {
      const vorher = stelleWiederHer(dataDir, arg);
      console.log('Wiederhergestellt aus ' + arg + '. Der vorherige Stand liegt in ' + vorher + '. Jetzt den Container neu starten.');
    } else { console.log('Aufruf: node lib/sicherung.js erstellen | liste | wiederherstellen <datei>'); process.exit(1); }
  } catch (e) { console.error('Fehler: ' + e.message); process.exit(1); }
}
