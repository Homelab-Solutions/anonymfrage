// Notfall-Werkzeug (im Container): setzt das Passwort eines Kontos auf "admin" zurueck.
// Aufruf: node lib/passwort-zuruecksetzen.js <benutzername>
const bcrypt = require('bcryptjs');
const path = require('path');
const Store = require('./store');
const store = new Store(path.join(process.env.DATA_DIR || path.join(__dirname, '..', 'data'), 'store.json'));
const name = String(process.argv[2] || '').trim().toLowerCase();
if (!name) { console.error('Benutzername fehlt.'); process.exit(1); }
const user = store.data.users.find((u) => u.username.toLowerCase() === name);
if (!user) { console.error('Konto nicht gefunden.'); process.exit(1); }
user.passwordHash = bcrypt.hashSync('admin', 10);
user.mustChange = true;
store.save();
console.log('Passwort zurueckgesetzt (admin). Jetzt den Container neu starten (docker restart), danach mit admin anmelden und ein neues Passwort waehlen.');
