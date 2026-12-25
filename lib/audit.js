'use strict';
// Einfaches Audit-Protokoll für Verwaltungsaktionen (nur Zeit, Benutzer, Aktion, Ergebnis; nie Inhalte, Schlüssel oder Adressen).
const fs = require('fs');
const path = require('path');

function schreibe(dataDir, benutzer, aktion, ok) {
  try {
    fs.mkdirSync(dataDir, { recursive: true });
    fs.appendFileSync(path.join(dataDir, 'audit.log'), JSON.stringify({ zeit: new Date().toISOString(), benutzer: String(benutzer || ''), aktion, ok: ok !== false }) + '\n', { mode: 0o600 });
  } catch (e) { console.error('[audit] nicht geschrieben:', e.message); }
}
module.exports = { schreibe };
