'use strict';
// Datenschlüssel holen, ohne versehentlich einen neuen zu erzeugen: Liegt bereits ein verschlüsselter Datenspeicher vor und
// fehlt der Schlüssel, wäre ein neuer Schlüssel wertlos und würde den eigentlichen Fehler verdecken.
const fs = require('fs');
const path = require('path');
const ev = require('./export-verschluesselung');

/** Vorhandener Schlüssel (DATA_KEY oder data/.data-key), sonst null. Erzeugt nie etwas. */
function vorhanden(dataDir) {
  if (process.env.DATA_KEY) return ev.datenschluessel(dataDir);
  try {
    const k = Buffer.from(fs.readFileSync(path.join(dataDir, '.data-key'), 'utf8').trim(), 'hex');
    return k.length === 32 ? k : null;
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
}

/** Schlüssel für den Betrieb; neu erzeugt wird er nur, wenn es noch keine verschlüsselten Daten gibt. */
function holeOderErzeuge(dataDir) {
  const k = vorhanden(dataDir);
  if (k) return k;
  let roh = null;
  try { roh = fs.readFileSync(path.join(dataDir, 'store.json')); } catch (e) { if (e.code !== 'ENOENT') throw e; }
  if (roh && ev.istRuheVerschluesselt(roh)) {
    throw new Error('Datenschlüssel fehlt (DATA_KEY oder ' + path.join(dataDir, '.data-key') + '), die Daten sind aber verschlüsselt. '
      + 'Bitte die Schlüsseldatei zurücklegen oder eine Sicherung mit den 12 Wörtern zurückspielen (siehe README, „Wiederherstellen“).');
  }
  return ev.datenschluessel(dataDir);
}

/** Dateien, die ein Werkzeug als root anlegt (docker exec), gehören danach dem Besitzer des Datenordners. */
function gleicherBesitzer(dataDir, ...dateien) {
  if (typeof process.getuid !== 'function' || process.getuid() !== 0) return;
  try { const s = fs.statSync(dataDir); for (const f of dateien) fs.chownSync(f, s.uid, s.gid); } catch (e) { /* beim nächsten Start passt das Startskript die Rechte an */ }
}

module.exports = { vorhanden, holeOderErzeuge, gleicherBesitzer };
