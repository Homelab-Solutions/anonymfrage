'use strict';
// Dauerhaftes Sitzungsgeheimnis: SESSION_SECRET aus der Umgebung, sonst zufaellig erzeugt und unter
// <DATA_DIR>/.session-secret (Modus 600) gespeichert. So bleiben Anmeldungen ueber Neustarts und Updates gueltig.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function sitzungsGeheimnis(dataDir) {
  const env = process.env.SESSION_SECRET;
  if (env && env.length >= 16) return env;
  const datei = path.join(dataDir, '.session-secret');
  fs.mkdirSync(dataDir, { recursive: true });
  try {
    const vorhanden = fs.readFileSync(datei, 'utf8').trim();
    if (vorhanden.length >= 32) return vorhanden;
  } catch (e) { /* noch nicht vorhanden */ }
  const neu = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(datei, neu, { mode: 0o600 });
  return neu;
}

module.exports = { sitzungsGeheimnis };
