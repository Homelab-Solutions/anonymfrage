'use strict';
// Sicherung und Wiederherstellung des Datenbestands (store.json + Schlüsseldateien).
// Eine Sicherung ist eine einzelne JSON-Datei unter <DATA_DIR>/sicherungen/ (Modus 600).
// store.json liegt bereits verschlüsselt vor. Die Schlüsseldateien (.data-key, .totp-key, .session-secret) werden VERSIEGELT,
// sobald der Export-Schlüssel eingerichtet ist: Sie lassen sich dann nur mit der Wiederherstellungs-Wortfolge öffnen.
// Kommandozeile (im Container):
//   node lib/sicherung.js erstellen
//   node lib/sicherung.js liste
//   node lib/sicherung.js wiederherstellen <dateiname> [--woerter "wort1 … wort12"]   (oder Umgebung WOERTER; danach neu starten)
const fs = require('fs');
const path = require('path');
const ev = require('./export-verschluesselung');

const SCHLUESSELDATEIEN = ['.data-key', '.totp-key', '.session-secret'];
const DATEIEN = ['store.json', ...SCHLUESSELDATEIEN];
const NAME = /^sicherung-\d{8}-\d{6}(-\d+)?\.json$/;

function ordner(dataDir) { return path.join(dataDir, 'sicherungen'); }

function zeitstempel(d) {
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

function leseStore(dataDir, buf) {
  const roh = ev.istRuheVerschluesselt(buf) ? ev.entschluessleRuhe(buf, ev.datenschluessel(dataDir)) : buf;
  return JSON.parse(roh.toString('utf8'));
}

function erstelle(dataDir, opts) {
  const o = opts || {};
  let storeBuf;
  try { storeBuf = fs.readFileSync(path.join(dataDir, 'store.json')); } catch (e) { throw new Error('Keine store.json im Datenordner.'); }
  const store = leseStore(dataDir, storeBuf); // nur gültige Daten sichern
  const datensatz = (store.settings && store.settings.exportSchluessel) || null;
  const dateien = { 'store.json': { b64: storeBuf.toString('base64'), versiegelt: false } };
  for (const f of SCHLUESSELDATEIEN) {
    let buf;
    try { buf = fs.readFileSync(path.join(dataDir, f)); } catch (e) { continue; }
    dateien[f] = datensatz ? { b64: ev.versiegele(buf, datensatz).toString('base64'), versiegelt: true } : { b64: buf.toString('base64'), versiegelt: false };
  }
  const ziel = ordner(dataDir);
  fs.mkdirSync(ziel, { recursive: true, mode: 0o700 });
  let name = `sicherung-${zeitstempel(new Date())}.json`;
  for (let i = 2; fs.existsSync(path.join(ziel, name)); i++) name = `sicherung-${zeitstempel(new Date())}-${i}.json`;
  fs.writeFileSync(path.join(ziel, name), JSON.stringify({ app: 'anonymfrage', version: 2, erstellt: new Date().toISOString(), schluesselDatensatz: datensatz, dateien }), { mode: 0o600 });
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

function stelleWiederHer(dataDir, name, opts) {
  const woerter = opts && opts.woerter;
  if (!NAME.test(String(name || ''))) throw new Error('Ungueltiger Dateiname (erwartet sicherung-JJJJMMTT-HHMMSS.json).');
  const daten = JSON.parse(fs.readFileSync(path.join(ordner(dataDir), name), 'utf8'));
  if (!daten || daten.app !== 'anonymfrage' || !daten.dateien) throw new Error('Keine gueltige Anonymfrage-Sicherung.');
  // Eintraege normalisieren (Version 1 speicherte Klartext-Strings)
  const eintrag = (f) => {
    const e = daten.dateien[f];
    if (e == null) return null;
    if (typeof e === 'string') return { buf: Buffer.from(e, 'utf8'), versiegelt: false };
    return { buf: Buffer.from(e.b64, 'base64'), versiegelt: !!e.versiegelt };
  };
  const st = eintrag('store.json');
  if (!st) throw new Error('Sicherung enthaelt keine Daten.');
  // Schluesseldateien vorbereiten (vor jeder Aenderung, damit ein Fehler nichts halb zurueckspielt)
  const schreiben = [['store.json', st.buf]];
  for (const f of SCHLUESSELDATEIEN) {
    const e = eintrag(f);
    if (!e) continue;
    const lokal = fs.existsSync(path.join(dataDir, f));
    if (!e.versiegelt) { schreiben.push([f, e.buf]); continue; }
    if (woerter) {
      const klar = ev.oeffneSiegel(e.buf, daten.schluesselDatensatz, woerter);
      if (!klar) throw new Error('Die Wiederherstellungs-Wortfolge passt nicht zu dieser Sicherung.');
      schreiben.push([f, klar]);
    } else if (!lokal && !(f === '.data-key' && process.env.DATA_KEY)) {
      throw new Error('Die Sicherung ist versiegelt und es fehlt die Datei ' + f + ': bitte mit der Wiederherstellungs-Wortfolge zurückspielen (--woerter).');
    } // sonst bleibt die vorhandene Datei unverändert
  }
  const key = (schreiben.find(([f]) => f === '.data-key') || [])[1];
  if (ev.istRuheVerschluesselt(st.buf) ? !(key || ev.datenschluessel(dataDir)) : false) throw new Error('Kein Datenschluessel.');
  const pruef = ev.istRuheVerschluesselt(st.buf) ? ev.entschluessleRuhe(st.buf, key ? Buffer.from(key.toString('utf8').trim(), 'hex') : ev.datenschluessel(dataDir)) : st.buf;
  const store = JSON.parse(pruef.toString('utf8'));
  if (!Array.isArray(store.users) || !Array.isArray(store.surveys)) throw new Error('Sicherung enthaelt keine gueltigen Daten.');
  let vorher = '(keine – aktueller Stand nicht lesbar)';
  try { vorher = erstelle(dataDir); } catch (e) { /* z. B. Schlüsseldatei fehlt: dann gibt es nichts Lesbares zu sichern */ } // aktueller Stand bleibt als eigene Sicherung erhalten
  for (const [f, buf] of schreiben) {
    const ziel = path.join(dataDir, f);
    fs.writeFileSync(ziel + '.tmp', buf, { mode: 0o600 });
    fs.renameSync(ziel + '.tmp', ziel);
  }
  return vorher;
}

module.exports = { erstelle, liste, stelleWiederHer, raeumeAuf, DATEIEN };

if (require.main === module) {
  const dataDir = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
  const args = process.argv.slice(2);
  const wi = args.indexOf('--woerter');
  const woerter = wi >= 0 ? args[wi + 1] : process.env.WOERTER;
  const [befehl, arg] = args;
  try {
    if (befehl === 'erstellen') console.log('Sicherung erstellt: ' + erstelle(dataDir));
    else if (befehl === 'liste') console.log(liste(dataDir).join('\n') || '(keine Sicherungen)');
    else if (befehl === 'wiederherstellen') {
      const vorher = stelleWiederHer(dataDir, arg, { woerter });
      console.log('Wiederhergestellt aus ' + arg + '. Der vorherige Stand liegt in ' + vorher + '. Jetzt den Container neu starten.');
    } else { console.log('Aufruf: node lib/sicherung.js erstellen | liste | wiederherstellen <datei> [--woerter "…"]'); process.exit(1); }
  } catch (e) { console.error('Fehler: ' + e.message); process.exit(1); }
}
