// Notfall-Werkzeug (im Container): setzt das Passwort eines Kontos auf "admin" zurueck.
// Aufruf: node lib/passwort-zuruecksetzen.js <benutzername>
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');
const Store = require('./store');
const schluessel = require('./datenschluessel');
const dataDir = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
const datei = path.join(dataDir, 'store.json');
const name = String(process.argv[2] || '').trim().toLowerCase();
if (!name) { console.error('Benutzername fehlt.'); process.exit(1); }
if (!fs.existsSync(datei)) { console.error('Keine Daten gefunden: ' + datei); process.exit(1); }
let store;
try { store = new Store(datei, { key: schluessel.vorhanden(dataDir) }); } catch (e) { console.error('Fehler: ' + e.message); process.exit(1); }
const user = store.data.users.find((u) => u.username.toLowerCase() === name);
if (!user) { console.error('Konto nicht gefunden.'); process.exit(1); }
user.passwordHash = bcrypt.hashSync('admin', 10);
user.mustChange = true;
store.save();
schluessel.gleicherBesitzer(dataDir, datei);
console.log('Passwort zurueckgesetzt (admin). Jetzt den Container neu starten (docker restart), danach mit admin anmelden und ein neues Passwort waehlen.');
