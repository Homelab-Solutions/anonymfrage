// Anonymfrage: Umfragen mit anonymen Antworten.
// Anonymitaet: Antworten werden ausschliesslich mit surveyId + Antworten (+ Tagesdatum) gespeichert.
// Es werden KEINE IPs, User-Agents, Teilnehmerkennungen oder sonstige Teilnehmermerkmale
// gespeichert; das Access-Log enthaelt nur Methode, Route (ohne Umfrage-Link) und Status.
const express = require('express');
const session = require('express-session');
const compression = require('compression');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const Store = require('./lib/store');
const { seed, standardZugangAktiv } = require('./lib/seed');
const U = require('./lib/util');
const { sammleFragen } = require('./lib/formfragen');
const { sitzungsGeheimnis } = require('./lib/geheimnis');
const sicherung = require('./lib/sicherung');
const ev = require('./lib/export-verschluesselung');
const exportstd = require('./lib/exportstandard');
const audit = require('./lib/audit');
const { erzeugeSchutz, haerteServer } = require('./lib/schutz.cjs');
const VERSION = require('./package.json').version;

const PORT = Number(process.env.PORT) || 3009;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
// Registrierung ist ohne ausdrückliche Einstellung AUS (Admin schaltet sie in der Verwaltung ein).
const REG_ENV = /^(1|true|yes|on)$/i.test(process.env.ALLOW_REGISTRATION || 'false');
const SITZUNG_MS = 1000 * 60 * 60 * 8;
const TYPES = { single: 'Einfachauswahl', multiple: 'Mehrfachauswahl', dropdown: 'Dropdown', rating: 'Bewertung 1–10', text: 'Freitext' };
const CHOICE = ['single', 'multiple', 'dropdown'];

// Daten liegen verschlüsselt auf der Platte (AES-256-GCM, Schlüssel aus DATA_KEY oder data/.data-key, nie in der Datei selbst).
const store = new Store(path.join(DATA_DIR, 'store.json'), { key: require('./lib/datenschluessel').holeOderErzeuge(DATA_DIR) });
// Nach einer Wiederherstellung von aussen: beenden, damit der Container mit den zurückgespielten Daten neu startet
if (require.main === module) store.beiFremdAenderung = (err) => { console.error(err.message); setTimeout(() => process.exit(1), 200); };
seed(store);
if (store.klartextGeladen) store.save(); // Altbestand im Klartext → verschlüsselt speichern
const QRCode = require('qrcode');
const zf = require('./lib/zweiFaktor').erzeuge(store, DATA_DIR);
// Der Administrator kann die Registrierung im Betrieb ein- und ausschalten (überschreibt ALLOW_REGISTRATION)
const allowReg = () => (typeof store.data.settings.allowRegistration === 'boolean' ? store.data.settings.allowRegistration : REG_ENV);

const loginLimiter = U.makeLimiter(10, 10 * 60 * 1000);   // je Benutzername
const kontoIpLimiter = U.makeLimiter(30, 10 * 60 * 1000); // Anmeldung je Adresse (nur im Speicher, nie gespeichert/protokolliert)
const regLimiter = U.makeLimiter(5, 60 * 60 * 1000);      // Registrierung je Adresse (nur im Speicher)
const unlockLimiter = U.makeLimiter(30, 10 * 60 * 1000);  // je Umfrage (bewusst ohne IP)
const submitLimiter = U.makeLimiter(300, 60 * 1000);      // Antworten je Umfrage und Minute (bewusst ohne IP)
const MAX_ANTWORTEN = 50000;                              // je Umfrage
// Vergleichs-Hash für unbekannte Benutzernamen (gleiche Rechenzeit, keine Namensausspähung)
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), 10);
const pwFinger = (u) => crypto.createHash('sha256').update(String(u.passwordHash)).digest('hex').slice(0, 16);
const E = U.escapeHtml;

const app = express();
app.disable('x-powered-by');
// Nur Adressen aus lokalen Netzen gelten als Proxy (für https-Erkennung der Teilen-Links und sichere Cookies).
const TP = String(process.env.TRUST_PROXY || 'loopback, linklocal, uniquelocal').trim();
app.set('trust proxy', /^(true|1)$/i.test(TP) ? true : /^(false|0|)$/i.test(TP) ? false : TP);
// Schutz gegen Suchläufe, Rateversuche und Massen-Registrierung (interne Adressen nie gesperrt).
// Adressen stehen nur im Arbeitsspeicher; ins Protokoll kommt bewusst keine (Anonymität).
const schutz = erzeugeSchutz({
  hinterProxy: process.env.HINTER_PROXY !== '0',
  maxJeMinute: 1200,   // viele Teilnehmende können hinter einer Adresse sitzen (WLAN)
  maxAbgewiesen: 20,
  registrierungenJeStunde: () => store.data.settings.registrationMax ?? 10,
  entsperrDatei: path.join(DATA_DIR, 'entsperren.txt'),
  melde: async (eintraege) => { for (const e of eintraege) console.log('[schutz]', e.grund, e.bis ? 'gesperrt bis ' + e.bis : ''); }
});
app.use(schutz.middleware);
app.use(compression());

// Kein IP-/Header-Logging. Der geheime Umfrage-Link wird nicht protokolliert.
app.use((req, res, next) => {
  res.on('finish', () => {
    const p = req.path.replace(/^\/s\/[^/]+/, '/s/:link');
    if (p !== '/healthz') console.log('[access]', req.method, p, res.statusCode);
  });
  next();
});

// Sicherheits-Header. Kein frame-ancestors/X-Frame-Options, damit die AppFactory-Vorschau einbetten kann.
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  // same-origin statt no-referrer: Der Umfrage-Link geht nie an fremde Seiten, eigene Formulare senden aber ihre Herkunft (CSRF-Prüfung).
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), interest-cohort=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Content-Security-Policy',
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'");
  next();
});

app.get('/healthz', (req, res) => res.json({ ok: true }));
// Statische Dateien werden mit ?v=<Version> verlinkt und dürfen lange im Browser bleiben.
app.use(express.static(path.join(__dirname, 'public'), {
  maxAge: '1h',
  setHeaders: (res, p, stat) => { if (res.req && res.req.query && res.req.query.v === VERSION) res.setHeader('Cache-Control', 'public, max-age=2592000, immutable'); }
}));
app.use(express.urlencoded({ extended: false, limit: '256kb' }));

// Schutz vor fremden Formularen (CSRF): POST nur von der eigenen Herkunft.
app.use((req, res, next) => {
  if (req.method === 'POST') {
    const o = req.get('origin');
    if (o) {
      let ok = false;
      // „null“ senden Browser z. B., wenn ein Proxy „no-referrer“ setzt; dann entscheidet Sec-Fetch-Site.
      if (o === 'null') ok = req.get('sec-fetch-site') === 'same-origin';
      else try { ok = new URL(o).host === req.get('host'); } catch (e) { ok = false; }
      if (!ok) return res.status(403).send('Ungültige Herkunft der Anfrage.');
    }
  }
  next();
});

const sitzungsSpeicher = require('./lib/sitzungen')(session, path.join(DATA_DIR, 'sitzungen'), { maxDauer: SITZUNG_MS });
app.use(session({
  name: 'sid',
  secret: sitzungsGeheimnis(DATA_DIR),
  store: sitzungsSpeicher,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: 'auto', maxAge: SITZUNG_MS }
}));

app.use((req, res, next) => {
  req.user = req.session.userId ? store.data.users.find((u) => u.id === req.session.userId) || null : null;
  // Passwort geändert oder zurückgesetzt: alte Sitzungen gelten nicht mehr
  if (req.user && req.session.pwf !== pwFinger(req.user)) {
    req.user = null;
    return req.session.destroy(() => res.redirect('/login'));
  }
  next();
});

// Erstzugang: bis das Passwort geaendert ist, ist nur die Passwort-Seite erreichbar
app.use((req, res, next) => {
  if (!req.user || req.user.mustChange !== true) return next();
  if (req.path === '/konto/passwort' || req.path === '/logout' || /\.(css|js|ico|png|svg)$/.test(req.path)) return next();
  res.redirect('/konto/passwort');
});

// Verlangt der Administrator 2FA, bleibt bis zur Einrichtung nur die 2FA-Seite erreichbar
app.use((req, res, next) => {
  if (!req.user || req.user.mustChange === true || zf.aktiv(req.user) || !zf.erzwungen()) return next(); // erst das Passwort, dann 2FA
  if (req.path.startsWith('/konto/2fa') || req.path === '/logout' || /\.(css|js|ico|png|svg)$/.test(req.path)) return next();
  res.redirect('/konto/2fa');
});

// ---------- Seitenrahmen ----------
function page(req, title, body, opts) {
  const o = opts || {};
  const path0 = req.path;
  const link = (href, text) => `<a href="${href}"${path0 === href ? ' aria-current="page"' : ''}>${text}</a>`;
  const nav = req.user
    ? `${link('/', 'Start')}${link('/my', 'Meine Umfragen')}${link('/surveys/new', 'Neue Umfrage')}${req.user.role === 'admin' ? link('/admin', 'Verwaltung') : ''}${link('/konto/passwort', 'Passwort')}${link('/konto/2fa', '2FA')}<span class="who">${E(req.user.username)}</span><a href="/logout">Abmelden</a>`
    : `${link('/', 'Start')}${link('/login', 'Anmelden')}${allowReg() ? link('/register', 'Registrieren') : ''}`;
  const scripts = ['/app.js'].concat(o.scripts || []).map((s) => `<script src="${s}?v=${VERSION}" defer></script>`).join('');
  return `<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>${E(title)} · Anonymfrage</title>
<link rel="icon" type="image/png" href="/favicon.png">
<link rel="apple-touch-icon" href="/icon-192.png">
<script src="/thema.js?v=${VERSION}"></script>
<link rel="stylesheet" href="/style.css?v=${VERSION}">
${scripts}
</head>
<body${o.bodyAttrs ? ' ' + o.bodyAttrs : ''}>
<a class="skip" href="#main">Zum Inhalt springen</a>
<header>
  <a class="brand" href="/"><img src="/icon-192.png" alt="" width="28" height="28">Anonymfrage</a>
  <nav aria-label="Hauptnavigation">${nav}</nav>
</header>
<main id="main">
${req.user && !zf.aktiv(req.user) && !/^\/konto\/2fa/.test(path0) ? `<div class="card"><p class="notice warn" role="status"><strong>Zwei-Faktor-Anmeldung ist noch nicht eingerichtet.</strong> Ohne sie genügt ein gestohlenes oder erratenes Passwort, um auf deine Umfragen und Ergebnisse zuzugreifen. Die Verantwortung für den Schutz der Daten liegt bei dir als Betreiber bzw. Nutzer. <a href="/konto/2fa">Jetzt einrichten</a></p></div>` : ''}
${body}
</main>
<footer>
  <p class="themawahl"><label for="thema">Design</label> <select id="thema" data-thema>
    <option value="auto">Automatisch</option><option value="hell">Hell</option><option value="dunkel">Dunkel</option><option value="tinte">Tinte</option><option value="kreide">Kreide</option>
  </select></p>
  <p>Datenschutz: Antworten werden nicht mit Personen, IP-Adressen oder Geräten verknüpft; gespeichert wird nur das Tagesdatum. Mehrfachteilnahmen sind möglich und werden nicht verhindert.
  Für den Zugang zur Umfrage wird nach der Passworteingabe ein technisch notwendiges Sitzungs-Cookie ohne Personenbezug gesetzt; es ist nicht mit der gespeicherten Antwort verknüpft.
  Ein vorgeschalteter Proxy kann eigene Zugriffslogs führen.</p>
</footer>
</body>
</html>`;
}

function errorPage(req, res, status, message, back) {
  return res.status(status).send(page(req, 'Fehler',
    `<div class="card"><p class="notice err" role="alert">${message}</p>${back ? `<p><a class="btn secondary" href="${back}">Zurück</a></p>` : ''}</div>`));
}

function baseUrl(req) { return req.protocol + '://' + req.get('host'); }

function requireLogin(req, res, next) {
  if (!req.user) return res.redirect('/login');
  next();
}

function requireOwner(req, res, next) {
  const s = store.data.surveys.find((x) => x.id === req.params.id);
  if (!s) return errorPage(req, res, 404, 'Umfrage nicht gefunden.', '/my');
  if (s.ownerId !== req.user.id) return errorPage(req, res, 403, 'Kein Zugriff: Nur der Ersteller darf diese Umfrage verwalten.', '/my');
  req.survey = s;
  next();
}

function startSession(req, res, user, target) {
  // Neue Sitzungs-ID nach der Anmeldung (Schutz vor Session-Fixation).
  req.session.regenerate((err) => {
    if (err) return errorPage(req, res, 500, 'Sitzung konnte nicht gestartet werden.');
    req.session.userId = user.id;
    req.session.pwf = pwFinger(user);
    req.session.save(() => res.redirect(target));
  });
}

function validateSurveyPayload(body) {
  const errors = [];
  const title = String(body.title || '').trim();
  if (!title) errors.push('Titel fehlt.');
  if (title.length > 200) errors.push('Titel zu lang (max. 200 Zeichen).');
  const startAt = new Date(body.startAt);
  const endAt = new Date(body.endAt);
  if (Number.isNaN(startAt.getTime()) || Number.isNaN(endAt.getTime())) errors.push('Start- oder Endzeit fehlt/ungültig.');
  else if (endAt <= startAt) errors.push('Das Ende muss nach dem Start liegen.');
  const rawQs = Array.isArray(body.questions) ? body.questions : [];
  if (rawQs.length === 0) errors.push('Mindestens eine Frage erforderlich.');
  if (rawQs.length > 50) errors.push('Maximal 50 Fragen.');
  const questions = rawQs.slice(0, 50).map((rq, i) => {
    const text = String(rq.text || '').trim();
    if (!text) errors.push(`Frage ${i + 1}: Fragetext fehlt.`);
    const type = String(rq.type || '');
    if (!TYPES[type]) errors.push(`Frage ${i + 1}: Unbekannter Fragetyp.`);
    const labels = CHOICE.includes(type)
      ? (Array.isArray(rq.options) ? rq.options : []).map((o) => String(o.label || '').trim()).filter(Boolean)
      : [];
    if (CHOICE.includes(type) && labels.length < 2) errors.push(`Frage ${i + 1}: Auswahlfragen brauchen mindestens 2 Optionen.`);
    if (labels.length > 50) errors.push(`Frage ${i + 1}: Maximal 50 Optionen.`);
    // IDs werden ausschliesslich serverseitig vergeben (nie aus Formulardaten uebernommen).
    const id = 'q' + (i + 1);
    return {
      id,
      type,
      text: text.slice(0, 500),
      description: String(rq.description || '').trim().slice(0, 1000),
      required: rq.required === true,
      options: labels.slice(0, 50).map((label, j) => ({ id: id + '_o' + (j + 1), label: label.slice(0, 200) }))
    };
  });
  return { errors, title, description: String(body.description || '').trim().slice(0, 2000), startAt, endAt, questions };
}

function responsesOf(s) { return store.data.responses.filter((r) => r.surveyId === s.id); }
function badge(s) { const st = U.statusOf(s); return `<span class="badge ${st}">${U.statusLabel(st)}</span>`; }

function shareBox(req, s) {
  const url = baseUrl(req) + '/s/' + s.slug;
  return `<div class="sharebox"><code id="shareUrl">${E(url)}</code><button type="button" class="btn small secondary" data-copy="shareUrl">Link kopieren</button></div>`;
}

// ---------- Oeffentliche Seiten ----------
app.get('/', (req, res) => {
  const active = store.data.surveys.filter((s) => U.statusOf(s) === 'active').length;
  const cta = req.user
    ? '<a class="btn" href="/surveys/new">Neue Umfrage erstellen</a> <a class="btn secondary" href="/my">Meine Umfragen</a>'
    : `${allowReg() ? '<a class="btn" href="/register">Konto erstellen</a> ' : ''}<a class="btn secondary" href="/login">Anmelden</a>`;
  res.send(page(req, 'Start', `
    <div class="card hero">
      <h1>Anonyme Umfragen</h1>
      <p class="muted">Erstelle Umfragen, teile den Link und sieh die Ergebnisse live als Balkendiagramm.
      Antworten sind anonym – sie werden weder Konten noch IP-Adressen oder Geräten zugeordnet.</p>
      <p>Derzeit <strong>${active}</strong> aktive Umfrage(n) auf diesem Server.</p>
      <p class="row">${cta}</p>
    </div>
    <div class="card">
      <h2>So funktioniert es</h2>
      <ol>
        <li>Umfrage mit Zeitfenster und Fragen anlegen (Auswahl, Dropdown, Bewertung 1–10, Freitext).</li>
        <li>Link und Umfrage-Passwort an die Teilnehmenden weitergeben.</li>
        <li>Ergebnisse live ansehen, als CSV exportieren oder die Umfrage vorzeitig beenden.</li>
      </ol>
    </div>
  `));
});

app.get('/register', (req, res) => {
  if (!allowReg()) return errorPage(req, res, 403, 'Die Registrierung ist auf diesem Server deaktiviert.', '/login');
  res.send(page(req, 'Registrieren', `
    <div class="card narrow">
      <h1>Registrieren</h1>
      <form method="post" action="/register">
        <label for="u">Benutzername</label>
        <input type="text" id="u" name="username" required minlength="3" maxlength="32" pattern="[A-Za-z0-9._\\-]{3,32}" autocomplete="username">
        <p class="hp" aria-hidden="true"><label for="w">Webseite (leer lassen)</label><input type="text" id="w" name="website" tabindex="-1" autocomplete="off"></p>
        <label for="p">Passwort (mindestens 8 Zeichen)</label>
        <input type="password" id="p" name="password" required minlength="8" autocomplete="new-password">
        <p class="muted">Nur angemeldete Benutzer können Umfragen erstellen.</p>
        <button class="btn" type="submit">Konto erstellen</button>
      </form>
      <p class="muted">Schon dabei? <a href="/login">Anmelden</a></p>
    </div>
  `));
});

app.post('/register', (req, res) => {
  if (!allowReg()) return errorPage(req, res, 403, 'Die Registrierung ist auf diesem Server deaktiviert.', '/login');
  if (regLimiter.blocked(req.ip)) return errorPage(req, res, 429, 'Zu viele Registrierungen von dieser Adresse. Bitte später erneut versuchen.', '/login');
  if (String(req.body.website || '') !== '') return errorPage(req, res, 400, 'Registrierung abgelehnt.', '/register');
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  if (!/^[A-Za-z0-9._-]{3,32}$/.test(username)) return errorPage(req, res, 400, 'Benutzername: 3–32 Zeichen (Buchstaben, Ziffern, . _ -).', '/register');
  if (password.length < 8) return errorPage(req, res, 400, 'Passwort: mindestens 8 Zeichen.', '/register');
  if (password.length > 200) return errorPage(req, res, 400, 'Passwort: höchstens 200 Zeichen.', '/register');
  if (store.data.users.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
    return errorPage(req, res, 409, 'Benutzername bereits vergeben.', '/register');
  }
  const reg = schutz.registrierung(req.schutzQuelle);
  if (!reg.ok) return errorPage(req, res, reg.status, reg.meldung, '/login');
  regLimiter.fail(req.ip);
  const user = { id: crypto.randomUUID(), username, passwordHash: bcrypt.hashSync(password, 10), role: 'user', createdAt: new Date().toISOString() };
  store.data.users.push(user);
  store.save();
  startSession(req, res, user, '/my');
});


// ---------- Passwort aendern / vergessen ----------
app.get('/konto/passwort', (req, res) => {
  if (!req.user) return res.redirect('/login');
  const pflicht = req.user.mustChange === true ? '<p class="notice err" role="alert">Bitte jetzt ein eigenes Passwort festlegen.</p>' : '';
  const FEHLER = { alt: 'Das aktuelle Passwort ist falsch.', laenge: 'Das neue Passwort braucht 8 bis 200 Zeichen.', gleich: 'Bitte ein anderes Passwort wählen.' };
  const fehler = Object.hasOwn(FEHLER, String(req.query.fehler)) ? `<p class="notice err" role="alert">${FEHLER[req.query.fehler]}</p>` : '';
  res.send(page(req, 'Passwort ändern', `<div class="card narrow"><h1>Passwort ändern</h1>${pflicht}${fehler}
    <form method="post" action="/konto/passwort">
      <label for="alt">Aktuelles Passwort</label><input type="password" id="alt" name="alt" required autocomplete="current-password">
      <label for="neu">Neues Passwort (mindestens 8 Zeichen)</label><input type="password" id="neu" name="neu" required minlength="8" maxlength="200" autocomplete="new-password">
      <button class="btn" type="submit">Passwort speichern</button>
    </form></div>`));
});

app.post('/konto/passwort', async (req, res, next) => {
  try {
    if (!req.user) return res.redirect('/login');
    const alt = String(req.body.alt || '');
    const neu = String(req.body.neu || '');
    const zurueck = (m) => res.redirect('/konto/passwort?fehler=' + m);
    if (loginLimiter.blocked(req.user.username.toLowerCase())) return errorPage(req, res, 429, 'Zu viele Fehlversuche. Bitte in einigen Minuten erneut versuchen.', '/my');
    if (!(await bcrypt.compare(alt, req.user.passwordHash))) { loginLimiter.fail(req.user.username.toLowerCase()); return zurueck('alt'); }
    if (neu.length < 8 || neu.length > 200) return zurueck('laenge');
    if (neu === alt || neu === 'admin') return zurueck('gleich');
    req.user.passwordHash = await bcrypt.hash(neu, 10);
    delete req.user.mustChange;
    store.save();
    req.session.pwf = pwFinger(req.user); // diese Sitzung bleibt, alle anderen enden
    req.session.save(() => res.redirect('/my'));
  } catch (e) { next(e); }
});

app.get('/passwort-vergessen', (req, res) => {
  res.send(page(req, 'Passwort vergessen', `<div class="card narrow"><h1>Passwort vergessen</h1>
    <p>Diese App versendet keine E-Mails. Bitte wende dich an die Administration: Sie kann dein Passwort unter „Verwaltung“ zurücksetzen und gibt dir ein vorläufiges Passwort.</p>
    <p>Wenn das Administrator-Konto selbst betroffen ist, hilft die lokale Wiederherstellung auf dem Server:</p>
    <pre>docker exec -it &lt;Containername&gt; node lib/passwort-zuruecksetzen.js admin
docker restart &lt;Containername&gt;</pre>
    <p class="muted">Der Befehl setzt das Passwort auf <strong>admin</strong> zurück; danach muss beim nächsten Anmelden ein neues Passwort gewählt werden.</p>
    <p><a class="btn secondary" href="/login">Zurück zur Anmeldung</a></p></div>`));
});

app.get('/login', (req, res) => {
  if (req.user) return res.redirect('/my');
  res.send(page(req, 'Anmelden', `
    <div class="card narrow">
      <h1>Anmelden</h1>
      <form method="post" action="/login">
        <label for="u">Benutzername</label>
        <input type="text" id="u" name="username" required autocomplete="username" autofocus>
        <label for="p">Passwort</label>
        <input type="password" id="p" name="password" required autocomplete="current-password">
        <p><button class="btn" type="submit">Anmelden</button></p>
      </form>
      ${standardZugangAktiv(store) ? '<p class="notice" role="note">Erster Start: Benutzername <strong>admin</strong>, Passwort <strong>admin</strong>. Das Passwort muss danach sofort geändert werden.</p>' : ''}
      <p class="muted"><a href="/passwort-vergessen">Passwort vergessen?</a></p>
      ${allowReg() ? '<p class="muted">Neu hier? <a href="/register">Registrieren</a></p>' : ''}
    </div>
  `));
});

app.post('/login', async (req, res, next) => {
  try {
  const name = String(req.body.username || '').trim().toLowerCase().slice(0, 100);
  if (loginLimiter.blocked(name) || kontoIpLimiter.blocked(req.ip)) return errorPage(req, res, 429, 'Zu viele Fehlversuche. Bitte in einigen Minuten erneut versuchen.', '/login');
  const user = store.data.users.find((u) => u.username.toLowerCase() === name);
  const ok = await bcrypt.compare(String(req.body.password || '').slice(0, 200), user ? user.passwordHash : DUMMY_HASH);
  if (!user || !ok) {
    schutz.vermerke(req.schutzQuelle, 'abgewiesen');
    loginLimiter.fail(name);
    kontoIpLimiter.fail(req.ip);
    return errorPage(req, res, 401, 'Anmeldedaten falsch.', '/login');
  }
  // Mit 2FA erst nach dem zweiten Faktor zurücksetzen, sonst ließen sich Codes durch erneutes Anmelden unbegrenzt raten.
  if (!zf.aktiv(user)) loginLimiter.clear(name);
  if (zf.aktiv(user)) {
    return req.session.regenerate((err) => {
      if (err) return errorPage(req, res, 500, 'Sitzung konnte nicht gestartet werden.');
      req.session.pending2fa = { userId: user.id, bis: Date.now() + 5 * 60 * 1000, versuche: 0 };
      req.session.save(() => res.redirect('/login/2fa'));
    });
  }
  startSession(req, res, user, '/my');
  } catch (e) { next(e); }
});

function loginSchritt2(req, fehler) {
  return page(req, 'Zweiter Faktor', `
    <div class="card narrow">
      <h1>Zweiter Faktor</h1>
      ${fehler ? `<p class="notice err" role="alert">${E(fehler)}</p>` : ''}
      <form method="post" action="/login/2fa">
        <label for="c">Code aus der Authenticator-App (oder Wiederherstellungscode)</label>
        <input type="text" id="c" name="code" required autofocus autocomplete="one-time-code" autocapitalize="characters" spellcheck="false">
        <p><button class="btn" type="submit">Anmelden</button></p>
      </form>
    </div>`);
}

app.get('/login/2fa', (req, res) => {
  const p = req.session.pending2fa;
  if (!p || p.bis < Date.now()) return res.redirect('/login');
  res.send(loginSchritt2(req));
});

app.post('/login/2fa', (req, res) => {
  const p = req.session.pending2fa;
  if (!p || p.bis < Date.now() || p.versuche >= 5) return req.session.regenerate(() => res.redirect('/login'));
  const user = store.data.users.find((u) => u.id === p.userId);
  if (loginLimiter.blocked(user ? user.username.toLowerCase() : '?')) return errorPage(req, res, 429, 'Zu viele Fehlversuche. Bitte in einigen Minuten erneut versuchen.', '/login');
  if (!user || !zf.pruefe(user, req.body.code)) {
    p.versuche += 1;
    schutz.vermerke(req.schutzQuelle, 'abgewiesen');
    if (user) loginLimiter.fail(user.username.toLowerCase());
    kontoIpLimiter.fail(req.ip);
    return req.session.save(() => res.status(401).send(loginSchritt2(req, 'Der Code stimmt nicht.')));
  }
  loginLimiter.clear(user.username.toLowerCase());
  startSession(req, res, user, '/my');
});

// ---------- Konto: 2FA ----------
async function tfaSeite(req, res, extra) {
  const x = extra || {};
  res.setHeader('Cache-Control', 'no-store'); // zeigt Schlüssel oder Wiederherstellungscodes
  const an = zf.aktiv(req.user);
  let setup = '';
  if (!an && req.session.totpSetup) {
    const qr = await QRCode.toDataURL(zf.totp.otpauthUri(req.session.totpSetup, req.user.username, 'Anonymfrage'), { margin: 1, width: 220 });
    setup = `<p>1. Authenticator-App öffnen (z. B. Aegis, Google oder Microsoft Authenticator) und scannen:</p>
      <p><img src="${qr}" alt="QR-Code für die Authenticator-App" width="220" height="220"></p>
      <p>Oder den Schlüssel von Hand eintragen: <code class="schluessel">${E(req.session.totpSetup.replace(/(.{4})/g, '$1 ').trim())}</code></p>
      <form method="post" action="/konto/2fa/aktivieren"><label for="c">2. Den 6-stelligen Code aus der App eingeben</label>
      <input type="text" id="c" name="code" required autofocus autocomplete="one-time-code" inputmode="numeric"><p><button class="btn" type="submit">Bestätigen und aktivieren</button></p></form>`;
  }
  const pflicht = zf.erzwungen() && !an ? '<p class="notice err" role="alert">Der Administrator verlangt 2FA. Bitte jetzt einrichten.</p>' : '';
  const body = x.codes
    ? `<p class="notice ok">2FA ist aktiv.</p><p><strong>Wiederherstellungscodes</strong>: Jeder Code gilt einmal. Jetzt notieren, sie werden nicht noch einmal angezeigt.</p><pre>${E(x.codes.join('\n'))}</pre>`
    : an
      ? `<p>2FA ist <strong>aktiv</strong>. Nach dem Passwort wird ein Code verlangt. Noch <strong>${zf.restCodes(req.user)}</strong> unbenutzte Wiederherstellungscodes.</p>
        <form method="post" action="/konto/2fa/codes"><h2>Neue Wiederherstellungscodes</h2>
        <p class="muted">Die alten Codes werden dabei ungültig.</p>
        <label for="rp">Passwort</label><input type="password" id="rp" name="password" required autocomplete="current-password">
        <label for="rc">Aktueller Code aus der App</label><input type="text" id="rc" name="code" required autocomplete="one-time-code" inputmode="numeric">
        <p><button class="btn secondary" type="submit">Neue Codes erzeugen</button></p></form>${zf.erzwungen() ? '' : `<form method="post" action="/konto/2fa/ausschalten"><h2>Ausschalten</h2>
        <label for="pw">Passwort</label><input type="password" id="pw" name="password" required autocomplete="current-password">
        <label for="oc">Code (oder Wiederherstellungscode)</label><input type="text" id="oc" name="code" required autocomplete="one-time-code">
        <p><button class="btn secondary" type="submit">2FA ausschalten</button></p></form>`}`
      : setup || '<p>2FA schützt das Konto zusätzlich zum Passwort. Dafür wird eine Authenticator-App benötigt.</p><form method="post" action="/konto/2fa/start"><button class="btn" type="submit">2FA einrichten</button></form>';
  res.send(page(req, 'Zwei-Faktor-Anmeldung', `<div class="card narrow"><h1>Zwei-Faktor-Anmeldung (2FA)</h1>${pflicht}${x.fehler ? `<p class="notice err" role="alert">${E(x.fehler)}</p>` : ''}${body}</div>`));
}

app.get('/konto/2fa', requireLogin, (req, res, next) => tfaSeite(req, res).catch(next));
app.post('/konto/2fa/start', requireLogin, (req, res) => {
  if (!zf.aktiv(req.user)) req.session.totpSetup = zf.totp.neuesGeheimnis();
  req.session.save(() => res.redirect('/konto/2fa'));
});
app.post('/konto/2fa/aktivieren', requireLogin, (req, res, next) => {
  const g = req.session.totpSetup;
  if (!g || zf.aktiv(req.user)) return res.redirect('/konto/2fa');
  const codes = zf.aktiviere(req.user, g, req.body.code);
  if (!codes) return tfaSeite(req, res, { fehler: 'Der Code stimmt nicht. Bitte den aktuellen Code aus der App eingeben.' }).catch(next);
  delete req.session.totpSetup;
  tfaSeite(req, res, { codes }).catch(next);
});
app.post('/konto/2fa/ausschalten', requireLogin, async (req, res, next) => {
  try {
    if (!zf.aktiv(req.user) || zf.erzwungen()) return res.redirect('/konto/2fa');
    const name = req.user.username.toLowerCase();
    if (loginLimiter.blocked(name)) return await tfaSeite(req, res, { fehler: 'Zu viele Fehlversuche. Bitte später erneut versuchen.' });
    if (!(await bcrypt.compare(String(req.body.password || ''), req.user.passwordHash)) || !zf.pruefe(req.user, req.body.code)) {
      loginLimiter.fail(name);
      return await tfaSeite(req, res, { fehler: 'Passwort oder Code stimmt nicht.' });
    }
    zf.ausschalten(req.user);
    res.redirect('/konto/2fa');
  } catch (e) { next(e); }
});
// Neue Wiederherstellungscodes: nur mit Passwort UND aktuellem App-Code (kein alter Wiederherstellungscode)
app.post('/konto/2fa/codes', requireLogin, async (req, res, next) => {
  try {
    if (!zf.aktiv(req.user)) return res.redirect('/konto/2fa');
    const name = req.user.username.toLowerCase();
    const code = String(req.body.code || '').replace(/\s/g, '');
    if (loginLimiter.blocked(name)) return await tfaSeite(req, res, { fehler: 'Zu viele Fehlversuche. Bitte später erneut versuchen.' });
    if (!/^\d{6}$/.test(code) || !(await bcrypt.compare(String(req.body.password || ''), req.user.passwordHash)) || !zf.pruefe(req.user, code)) {
      loginLimiter.fail(name);
      return await tfaSeite(req, res, { fehler: 'Passwort oder Code stimmt nicht.' });
    }
    await tfaSeite(req, res, { codes: zf.neueCodes(req.user) });
  } catch (e) { next(e); }
});

// ---------- Verwaltung (Administrator) ----------
function requireAdmin(req, res, next) {
  if (!req.user) return res.redirect('/login');
  if (req.user.role !== 'admin') return errorPage(req, res, 403, 'Nur für Administratoren.', '/my');
  next();
}
app.get('/admin', requireAdmin, (req, res) => {
  const rows = store.data.users.map((u) => `<tr><td data-label="Name">${E(u.username)}</td><td data-label="Rolle">${u.role === 'admin' ? 'Administrator' : 'Benutzer'}</td><td data-label="2FA">${zf.aktiv(u) ? 'aktiv' : 'aus'}</td>
    <td class="actions">${zf.aktiv(u) ? `<form method="post" action="/admin/benutzer/${E(u.id)}/2fa-reset" data-confirm="2FA für ${E(u.username)} zurücksetzen?"><button class="btn small secondary" type="submit">2FA zurücksetzen</button></form>` : ''}
    ${u.id === req.user.id ? '<span class="muted">(du)</span>' : `<form method="post" action="/admin/benutzer/${E(u.id)}/passwort" data-confirm="Passwort von ${E(u.username)} zurücksetzen? Es wird ein vorläufiges Passwort angezeigt."><button class="btn small secondary" type="submit">Passwort zurücksetzen</button></form>
    <form method="post" action="/admin/benutzer/${E(u.id)}/loeschen" data-confirm="Konto ${E(u.username)} mit allen eigenen Umfragen und Antworten endgültig löschen?"><button class="btn small danger" type="submit">Löschen</button></form>`}</td></tr>`).join('');
  const sich = sicherung.liste(DATA_DIR);
  res.send(page(req, 'Verwaltung', `<div class="card">
    <h1>Verwaltung</h1>
    <form method="post" action="/admin/einstellungen">
      <label class="inline"><input type="checkbox" name="allowRegistration" value="1" ${allowReg() ? 'checked' : ''}> Registrierung erlauben</label>
      <label class="inline"><input type="checkbox" name="require2fa" value="1" ${zf.erzwungen() ? 'checked' : ''}> 2FA für alle verlangen</label>
      <label for="rm">Höchstens neue Registrierungen je Stunde (alle zusammen)</label><input type="number" id="rm" name="registrationMax" min="0" max="1000" value="${store.data.settings.registrationMax ?? 10}">
      <p><button class="btn" type="submit">Speichern</button></p>
    </form>
    <h2>Benutzer</h2>
    <table class="cards"><thead><tr><th>Name</th><th>Rolle</th><th>2FA</th><th>Aktionen</th></tr></thead><tbody>${rows}</tbody></table>
    <h2>Benutzer anlegen</h2>
    <form method="post" action="/admin/benutzer">
      <label for="nu">Benutzername</label><input type="text" id="nu" name="username" required autocomplete="off">
      <label for="np">Passwort (mind. 8 Zeichen)</label><input type="password" id="np" name="password" required minlength="8" autocomplete="new-password">
      <p><button class="btn" type="submit">Anlegen</button></p>
    </form></div>
    <div class="card"><h2>Sicherung</h2>
    <p class="muted">Täglich entsteht automatisch eine Sicherung unter <code>data/sicherungen/</code> (die letzten 14 bleiben). Zurückspielen auf dem Server: <code>docker exec &lt;Container&gt; node lib/sicherung.js wiederherstellen &lt;Datei&gt;</code>, danach den Container neu starten.</p>
    <p>Vorhanden: <strong>${sich.length}</strong>${sich.length ? ` · neueste: <code>${E(sich[sich.length - 1])}</code>` : ''}</p>
    <form method="post" action="/admin/sicherung"><button class="btn secondary" type="submit">Jetzt sichern</button></form></div>
    ${exportKarte(req)}`));
});
app.post('/admin/einstellungen', requireAdmin, (req, res) => {
  store.data.settings.allowRegistration = req.body.allowRegistration === '1';
  store.data.settings.require2fa = req.body.require2fa === '1';
  const max = String(req.body.registrationMax ?? '').trim();
  if (/^\d{1,4}$/.test(max) && Number(max) <= 1000) store.data.settings.registrationMax = Number(max);
  store.save();
  res.redirect('/admin');
});
app.post('/admin/benutzer', requireAdmin, (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  if (!/^[A-Za-z0-9._-]{3,32}$/.test(username)) return errorPage(req, res, 400, 'Benutzername: 3–32 Zeichen (Buchstaben, Ziffern, . _ -).', '/admin');
  if (password.length < 8 || password.length > 200) return errorPage(req, res, 400, 'Passwort: 8 bis 200 Zeichen.', '/admin');
  if (store.data.users.some((u) => u.username.toLowerCase() === username.toLowerCase())) return errorPage(req, res, 409, 'Der Benutzername ist schon vergeben.', '/admin');
  store.data.users.push({ id: crypto.randomUUID(), username, passwordHash: bcrypt.hashSync(password, 10), role: 'user', createdAt: new Date().toISOString() });
  store.save();
  res.redirect('/admin');
});
app.post('/admin/benutzer/:id/2fa-reset', requireAdmin, (req, res) => {
  const u = store.data.users.find((x) => x.id === req.params.id);
  if (u) zf.ausschalten(u);
  res.redirect('/admin');
});
app.post('/admin/benutzer/:id/passwort', requireAdmin, async (req, res, next) => {
  try {
    const u = store.data.users.find((x) => x.id === req.params.id);
    if (!u) return errorPage(req, res, 404, 'Konto nicht gefunden.', '/admin');
    if (u.id === req.user.id) return errorPage(req, res, 400, 'Das eigene Passwort bitte unter „Passwort“ ändern.', '/admin');
    const vorlaeufig = U.generateSurveyPassword();
    u.passwordHash = await bcrypt.hash(vorlaeufig, 10);
    u.mustChange = true; // beim nächsten Anmelden eigenes Passwort wählen; bestehende Sitzungen enden
    store.save();
    res.setHeader('Cache-Control', 'no-store');
    res.send(page(req, 'Passwort zurückgesetzt', `<div class="card narrow"><h1>Passwort zurückgesetzt</h1>
      <p>Vorläufiges Passwort für <strong>${E(u.username)}</strong> (wird nur jetzt angezeigt):</p>
      <div class="sharebox"><code id="tmpPw">${E(vorlaeufig)}</code><button type="button" class="btn small secondary" data-copy="tmpPw">Kopieren</button></div>
      <p class="muted">Beim nächsten Anmelden muss ein eigenes Passwort gewählt werden. Eine eingerichtete 2FA bleibt bestehen.</p>
      <p><a class="btn secondary" href="/admin">Zurück zur Verwaltung</a></p></div>`));
  } catch (e) { next(e); }
});
app.post('/admin/benutzer/:id/loeschen', requireAdmin, (req, res) => {
  const u = store.data.users.find((x) => x.id === req.params.id);
  if (!u) return errorPage(req, res, 404, 'Konto nicht gefunden.', '/admin');
  if (u.id === req.user.id) return errorPage(req, res, 400, 'Das eigene Konto kann nicht gelöscht werden.', '/admin');
  const ids = new Set(store.data.surveys.filter((s) => s.ownerId === u.id).map((s) => s.id));
  store.data.surveys = store.data.surveys.filter((s) => !ids.has(s.id));
  store.data.responses = store.data.responses.filter((r) => !ids.has(r.surveyId));
  store.data.users = store.data.users.filter((x) => x.id !== u.id);
  store.save();
  res.redirect('/admin');
});
app.post('/admin/sicherung', requireAdmin, (req, res) => {
  try { sicherung.erstelle(DATA_DIR, { behalten: 14 }); } catch (e) { return errorPage(req, res, 500, 'Sicherung fehlgeschlagen.', '/admin'); }
  res.redirect('/admin');
});


// ---------- Export, Schlüssel, Wiederherstellung (Standard AppFactory 3.19) ----------
const exportLimiter = U.makeLimiter(8, 10 * 60 * 1000); // je Administrator
function exportKarte(req) {
  const ds = store.data.settings.exportSchluessel;
  const tfa = zf.aktiv(req.user);
  const codeFeld = tfa ? '<label for="exc">2FA-Code (oder Wiederherstellungscode)</label><input type="text" id="exc" name="code" autocapitalize="characters" spellcheck="false" autocomplete="one-time-code" required>' : '';
  if (!ds) {
    return `<div class="card"><h2>Export und Schlüssel</h2>
      <p class="notice err" role="status"><strong>Noch nicht eingerichtet.</strong> Ohne Schlüssel gibt es keinen verschlüsselten Export, und die Sicherungen enthalten die Schlüsseldateien unversiegelt.</p>
      <p>Beim Einrichten erhältst du einen <strong>Entschlüsselungsschlüssel</strong> (Passwort für den Export) und <strong>12 Wiederherstellungs-Wörter</strong>. Beides wird nur einmal angezeigt; bitte ausdrucken und sicher aufbewahren.</p>
      <form method="post" action="/admin/export/start"><button class="btn" type="submit">Schlüssel einrichten</button></form></div>`;
  }
  return `<div class="card"><h2>Export und Schlüssel</h2>
    <p class="muted">Eingerichtet am ${E(String(store.data.settings.exportEingerichtet || '').slice(0, 10))}. Sicherungen werden versiegelt und lassen sich nur mit den 12 Wörtern zurückspielen, wenn die Schlüsseldateien auf dem Server fehlen.</p>
    <h3>Alles exportieren (ZIP, AES-256)</h3>
    <p class="muted">Alle Konten, Umfragen und Antworten, strukturiert (CSV und JSON), ohne Sperren. Das Passwort der ZIP-Datei ist dein Entschlüsselungsschlüssel.</p>
    <form method="post" action="/admin/export/download">
      <label for="exs">Entschlüsselungsschlüssel</label><input type="password" id="exs" name="schluessel" required autocomplete="off" spellcheck="false">
      ${codeFeld}
      <p><button class="btn" type="submit">Export herunterladen</button></p>
    </form>
    <h3>Schlüssel vergessen?</h3>
    <form method="post" action="/admin/export/wiederherstellen">
      <label for="exw">Die 12 Wiederherstellungs-Wörter</label><textarea id="exw" name="woerter" rows="2" required autocomplete="off" spellcheck="false"></textarea>
      ${codeFeld.replace('id="exc"', 'id="exc2"').replace('for="exc"', 'for="exc2"')}
      <p class="row"><button class="btn secondary" type="submit">Schlüssel anzeigen</button>
      <button class="btn secondary" type="submit" formaction="/admin/export/erneuern">Neuen Schlüssel setzen (alte Exporte bleiben nur mit dem alten Schlüssel lesbar)</button></p>
    </form>
    <p class="muted">Sind Schlüssel <em>und</em> Wörter verloren, lässt sich eine alte Exportdatei nicht mehr öffnen; aus dem laufenden System kann jederzeit ein neuer Export erzeugt werden. Der Hersteller hat keine Kopie und keine Hintertür.</p></div>`;
}
function schluesselSeite(req, res, titel, schluessel, woerter, bestaetigen) {
  res.setHeader('Cache-Control', 'no-store');
  res.send(page(req, titel, `<div class="card schluesselblatt"><h1>${E(titel)}</h1>
    <p class="notice err" role="alert"><strong>Nur jetzt sichtbar.</strong> Bitte ausdrucken oder abschreiben und getrennt vom Server aufbewahren.</p>
    <h2>Entschlüsselungsschlüssel</h2>
    <div class="sharebox"><code id="exk">${E(schluessel)}</code><button type="button" class="btn small secondary" data-copy="exk">Kopieren</button></div>
    ${woerter ? `<h2>Wiederherstellungs-Wörter</h2><ol class="woerter">${woerter.map((w) => `<li>${E(w)}</li>`).join('')}</ol>
    <p class="muted">Mit den 12 Wörtern lässt sich der Schlüssel zurückholen oder neu setzen. Eigene, selbst ausgedachte Wörter wären leichter zu erraten; deshalb erzeugt das Programm sie zufällig.</p>` : ''}
    <p><button type="button" class="btn secondary" data-print>Drucken</button></p>
    ${bestaetigen ? `<form method="post" action="/admin/export/bestaetigen"><h2>Abschreiben bestätigen</h2>
      <label for="exb">Gib die 12 Wörter zur Kontrolle noch einmal ein (Reihenfolge wie oben)</label>
      <textarea id="exb" name="woerter" rows="3" required autocomplete="off" spellcheck="false"></textarea>
      <p><button class="btn" type="submit">Bestätigen und einrichten</button></p></form>` : '<p><a class="btn" href="/admin">Zurück zur Verwaltung</a></p>'}
  </div>`));
}
function export2fa(req) { return !zf.aktiv(req.user) || zf.pruefe(req.user, req.body.code); }
function exportGesperrt(req, res) {
  if (exportLimiter.blocked(req.user.id)) { errorPage(req, res, 429, 'Zu viele Fehlversuche. Bitte in einigen Minuten erneut versuchen.', '/admin'); return true; }
  return false;
}
app.post('/admin/export/start', requireAdmin, (req, res) => {
  if (store.data.settings.exportSchluessel) return errorPage(req, res, 409, 'Der Schlüssel ist bereits eingerichtet.', '/admin');
  const e = exportstd.einrichtungVorbereiten(req.user.id);
  schluesselSeite(req, res, 'Schlüssel einrichten', e.schluessel, e.wortfolge, true);
});
app.post('/admin/export/bestaetigen', requireAdmin, (req, res) => {
  if (store.data.settings.exportSchluessel) return errorPage(req, res, 409, 'Der Schlüssel ist bereits eingerichtet.', '/admin');
  const r = exportstd.einrichtungBestaetigen(req.user.id, req.body.woerter);
  if (r.fehler === 'abgelaufen') return errorPage(req, res, 400, 'Die Einrichtung ist abgelaufen. Bitte neu starten.', '/admin');
  if (r.fehler) return errorPage(req, res, 400, 'Die Wörter stimmen nicht mit der Anzeige überein. Bitte zurück zur Verwaltung und die Einrichtung neu starten (es wird ein neuer Schlüssel erzeugt).', '/admin');
  store.data.settings.exportSchluessel = r.datensatz;
  store.data.settings.exportEingerichtet = new Date().toISOString();
  store.save();
  audit.schreibe(DATA_DIR, req.user.username, 'export-schluessel-eingerichtet');
  try { sicherung.erstelle(DATA_DIR, { behalten: 14 }); } catch (e) { console.error('[sicherung]', e.message); }
  res.redirect('/admin');
});
app.post('/admin/export/download', requireAdmin, (req, res) => {
  if (exportGesperrt(req, res)) return;
  const ds = store.data.settings.exportSchluessel;
  if (!ds) return errorPage(req, res, 409, 'Der Schlüssel ist noch nicht eingerichtet.', '/admin');
  const schluessel = String(req.body.schluessel || '');
  if (!ev.pruefeSchluessel(ds, schluessel) || !export2fa(req)) { // Reihenfolge: ein Tippfehler im Schlüssel verbraucht keinen Code
    exportLimiter.fail(req.user.id);
    audit.schreibe(DATA_DIR, req.user.username, 'export', false);
    return errorPage(req, res, 403, 'Schlüssel oder 2FA-Code stimmt nicht.', '/admin');
  }
  exportLimiter.clear(req.user.id);
  audit.schreibe(DATA_DIR, req.user.username, 'export', true);
  const datum = new Date().toISOString().slice(0, 10);
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', `attachment; filename="anonymfrage-export-${datum}.zip"`);
  res.setHeader('Cache-Control', 'no-store');
  ev.zipSchreibe(exportstd.eintraege(store, VERSION), ev.normalisiereSchluessel(schluessel), res).catch((e) => { console.error('[export]', e.message); res.destroy(); });
});
app.post('/admin/export/wiederherstellen', requireAdmin, (req, res) => {
  if (exportGesperrt(req, res)) return;
  const k = export2fa(req) ? ev.wiederherstelle(store.data.settings.exportSchluessel, req.body.woerter) : null;
  if (!k) { exportLimiter.fail(req.user.id); audit.schreibe(DATA_DIR, req.user.username, 'export-schluessel-zeigen', false); return errorPage(req, res, 403, 'Die Wörter oder der 2FA-Code stimmen nicht.', '/admin'); }
  exportLimiter.clear(req.user.id);
  audit.schreibe(DATA_DIR, req.user.username, 'export-schluessel-zeigen', true);
  schluesselSeite(req, res, 'Dein Entschlüsselungsschlüssel', k, null, false);
});
app.post('/admin/export/erneuern', requireAdmin, (req, res) => {
  if (exportGesperrt(req, res)) return;
  const n = export2fa(req) ? ev.erneuereSchluessel(store.data.settings.exportSchluessel, req.body.woerter) : null;
  if (!n) { exportLimiter.fail(req.user.id); audit.schreibe(DATA_DIR, req.user.username, 'export-schluessel-erneuert', false); return errorPage(req, res, 403, 'Die Wörter oder der 2FA-Code stimmen nicht.', '/admin'); }
  exportLimiter.clear(req.user.id);
  store.data.settings.exportSchluessel = n.datensatz;
  store.save();
  audit.schreibe(DATA_DIR, req.user.username, 'export-schluessel-erneuert', true);
  schluesselSeite(req, res, 'Neuer Entschlüsselungsschlüssel', n.schluessel, null, false);
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/'));
});

// ---------- Umfrage-Verwaltung (nur Ersteller) ----------
app.get('/my', requireLogin, (req, res) => {
  const mine = store.data.surveys.filter((s) => s.ownerId === req.user.id)
    .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  const anzahl = new Map();
  for (const r of store.data.responses) anzahl.set(r.surveyId, (anzahl.get(r.surveyId) || 0) + 1);
  const rows = mine.map((s) => `<tr>
      <td data-label="Titel"><a href="/manage/${E(s.id)}">${E(s.title)}</a></td>
      <td data-label="Status">${badge(s)}</td>
      <td data-label="Laufzeit">${U.timeTag(s.startAt)} → ${U.timeTag(s.endAt)}</td>
      <td data-label="Antworten">${anzahl.get(s.id) || 0}</td>
      <td class="actions">
        <a class="btn small" href="/manage/${E(s.id)}/results">Ergebnisse</a>
        <a class="btn small secondary" href="/manage/${E(s.id)}">Verwalten</a>
      </td>
    </tr>`).join('');
  res.send(page(req, 'Meine Umfragen', `
    <div class="card">
      <div class="row between"><h1>Meine Umfragen</h1><a class="btn" href="/surveys/new">+ Neue Umfrage</a></div>
      ${mine.length
        ? `<table class="cards"><thead><tr><th>Titel</th><th>Status</th><th>Laufzeit</th><th>Antworten</th><th>Aktionen</th></tr></thead><tbody>${rows}</tbody></table>`
        : '<p class="muted">Noch keine Umfragen. Erstelle deine erste Umfrage.</p>'}
    </div>
  `));
});

app.get('/surveys/new', requireLogin, (req, res) => {
  res.send(page(req, 'Neue Umfrage', `
    <div class="card">
      <h1>Neue Umfrage</h1>
      <form method="post" action="/surveys" id="surveyForm" novalidate>
        <label for="title">Titel *</label>
        <input type="text" id="title" name="title" required maxlength="200">
        <label for="description">Beschreibung (optional)</label>
        <textarea id="description" name="description" maxlength="2000"></textarea>
        <input type="hidden" name="tz" id="tz" value="0"><input type="hidden" name="tzEnd" id="tzEnd" value="0">
        <div class="row">
          <div class="grow"><label for="startAt">Start *</label><input type="datetime-local" id="startAt" name="startAt" required></div>
          <div class="grow"><label for="endAt">Ende *</label><input type="datetime-local" id="endAt" name="endAt" required></div>
        </div>
        <fieldset class="pw">
          <legend>Umfrage-Passwort</legend>
          <div class="row">
            <label class="inline"><input type="radio" name="pwMode" value="auto" checked> Automatisch erzeugen</label>
            <label class="inline"><input type="radio" name="pwMode" value="custom"> Selbst festlegen</label>
          </div>
          <div id="customPw" hidden><input type="text" name="customPassword" placeholder="Eigenes Passwort (mindestens 6 Zeichen)" minlength="6" maxlength="100" autocomplete="off" aria-label="Eigenes Umfrage-Passwort"></div>
        </fieldset>
        <h2>Fragen</h2>
        <div id="questions"></div>
        <p id="emptyHint" class="muted" hidden>Noch keine Frage. Füge unten eine hinzu.</p>
        <p class="row noprint">
          <button type="button" class="btn secondary small" data-add="single">+ Einfachauswahl</button>
          <button type="button" class="btn secondary small" data-add="multiple">+ Mehrfachauswahl</button>
          <button type="button" class="btn secondary small" data-add="dropdown">+ Dropdown</button>
          <button type="button" class="btn secondary small" data-add="rating">+ Bewertung 1–10</button>
          <button type="button" class="btn secondary small" data-add="text">+ Freitext</button>
        </p>
        <button class="btn" type="submit">Umfrage erstellen</button>
      </form>
    </div>
  `, { scripts: ['/create.js'] }));
});

app.post('/surveys', requireLogin, (req, res) => {
  const body = req.body;
  // Fragen aus flachen Feldern einsammeln (Reihenfolge der Felder bleibt erhalten).
  const questions = sammleFragen(body).map((q) => {
    const labels = String(q.optionsText || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    return {
      type: q.type, text: q.text, description: q.description || '',
      required: q.required === 'on',
      options: labels.map((label) => ({ label }))
    };
  });
  const start = U.parseLocalDateTime(body.startAt, body.tz);
  const end = U.parseLocalDateTime(body.endAt, body.tzEnd === undefined ? body.tz : body.tzEnd);
  const v = validateSurveyPayload({
    title: body.title, description: body.description,
    startAt: start ? start.toISOString() : '', endAt: end ? end.toISOString() : '', questions
  });
  if (v.errors.length) return errorPage(req, res, 400, v.errors.map(E).join('<br>'), '/surveys/new');
  const pwMode = body.pwMode === 'custom' ? 'custom' : 'auto';
  const plainPw = pwMode === 'custom' ? String(body.customPassword || '') : U.generateSurveyPassword();
  if (pwMode === 'custom' && (plainPw.length < 6 || plainPw.length > 100)) {
    return errorPage(req, res, 400, 'Eigenes Passwort: 6–100 Zeichen.', '/surveys/new');
  }
  const survey = {
    id: crypto.randomUUID(),
    slug: U.randomToken(),
    ownerId: req.user.id,
    title: v.title,
    description: v.description,
    startAt: v.startAt.toISOString(),
    endAt: v.endAt.toISOString(),
    passwordHash: bcrypt.hashSync(plainPw, 10),
    questions: v.questions,
    createdAt: new Date().toISOString()
  };
  store.data.surveys.push(survey);
  store.save();
  res.setHeader('Cache-Control', 'no-store'); // zeigt das Umfrage-Passwort
  res.send(page(req, 'Umfrage erstellt', `
    <div class="card">
      <p class="notice ok" role="status">Umfrage „${E(survey.title)}“ wurde erstellt.</p>
      <h2>Teilbarer Link</h2>
      ${shareBox(req, survey)}
      <h2>Umfrage-Passwort</h2>
      ${pwMode === 'auto'
        ? `<div class="sharebox"><code id="pwShow">${E(plainPw)}</code><button type="button" class="btn small secondary" data-copy="pwShow">Kopieren</button></div>
           <p class="notice info">Dieses Passwort wird nur jetzt einmal angezeigt (gespeichert wird nur ein Hash). Notiere es und gib es zusammen mit dem Link weiter.</p>`
        : '<p>Das von dir selbst festgelegte Passwort. Es wird nur als Hash gespeichert.</p>'}
      <p class="row"><a class="btn" href="/manage/${E(survey.id)}">Verwalten</a><a class="btn secondary" href="/manage/${E(survey.id)}/results">Ergebnisse</a><a class="btn secondary" href="/my">Meine Umfragen</a></p>
    </div>
  `));
});

app.get('/manage/:id', requireLogin, requireOwner, (req, res) => {
  const s = req.survey;
  const st = U.statusOf(s);
  const qs = s.questions.map((q, i) => `
    <tr>
      <td data-label="Nr.">${i + 1}</td>
      <td data-label="Frage">${E(q.text)}${q.required ? ' <span class="muted">(Pflicht)</span>' : ''}</td>
      <td data-label="Typ">${TYPES[q.type] || E(q.type)}</td>
      <td data-label="Optionen">${(q.options || []).map((o) => E(o.label)).join(', ') || '—'}</td>
    </tr>`).join('');
  res.send(page(req, 'Verwalten', `
    <div class="card">
      <h1>${E(s.title)} ${badge(s)}</h1>
      ${s.description ? `<p>${E(s.description)}</p>` : ''}
      <p class="muted">Laufzeit: ${U.timeTag(s.startAt)} → ${U.timeTag(s.endAt)} · ${responsesOf(s).length} Antwort(en)</p>
      <h2>Teilnahme-Link</h2>
      ${shareBox(req, s)}
      <p class="muted">Das Umfrage-Passwort wird nur als Hash gespeichert und kann nicht erneut angezeigt werden.</p>
      <p class="row">
        <a class="btn" href="/manage/${E(s.id)}/results">Ergebnisse ansehen</a>
        <a class="btn secondary" href="/manage/${E(s.id)}/export.csv">CSV-Export</a>
        <a class="btn secondary" href="/s/${E(s.slug)}">Teilnehmeransicht</a>
      </p>
      <div class="row">
        ${st === 'active' ? `<form method="post" action="/manage/${E(s.id)}/close" data-confirm="Umfrage jetzt beenden? Danach sind keine Antworten mehr möglich."><button class="btn secondary" type="submit">Jetzt beenden</button></form>` : ''}
        <form method="post" action="/manage/${E(s.id)}/delete" data-confirm="Umfrage inklusive aller Antworten endgültig löschen?"><button class="btn danger" type="submit">Umfrage löschen</button></form>
      </div>
    </div>
    <div class="card">
      <h2>Fragen (${s.questions.length})</h2>
      <table class="cards"><thead><tr><th>#</th><th>Frage</th><th>Typ</th><th>Optionen</th></tr></thead><tbody>${qs}</tbody></table>
    </div>
  `));
});

app.post('/manage/:id/close', requireLogin, requireOwner, (req, res) => {
  if (U.statusOf(req.survey) === 'active') {
    req.survey.endAt = new Date().toISOString();
    store.save();
  }
  res.redirect('/manage/' + req.survey.id);
});

app.post('/manage/:id/delete', requireLogin, requireOwner, (req, res) => {
  store.data.surveys = store.data.surveys.filter((s) => s.id !== req.survey.id);
  store.data.responses = store.data.responses.filter((r) => r.surveyId !== req.survey.id);
  store.save();
  res.redirect('/my');
});

app.get('/manage/:id/export.csv', requireLogin, requireOwner, (req, res) => {
  const s = req.survey;
  const rs = responsesOf(s);
  const header = ['Datum'].concat(s.questions.map((q) => q.text));
  const lines = [header.map(U.csvCell).join(',')];
  for (const r of rs) {
    const cells = [String(r.at || '').slice(0, 10)];
    for (const q of s.questions) {
      const a = (r.answers || []).find((x) => x.questionId === q.id);
      let v = a ? a.value : '';
      if (CHOICE.includes(q.type)) {
        const label = (id) => { const o = (q.options || []).find((x) => x.id === id); return o ? o.label : ''; };
        v = Array.isArray(v) ? v.map(label).join(' | ') : (v ? label(v) : '');
      }
      cells.push(v == null ? '' : v);
    }
    lines.push(cells.map(U.csvCell).join(','));
  }
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="umfrage-ergebnisse.csv"');
  res.send('﻿' + lines.join('\r\n') + '\r\n');
});

app.get('/manage/:id/results', requireLogin, requireOwner, (req, res) => {
  const s = req.survey;
  const agg = U.aggregate(s, responsesOf(s));
  const pct = (n) => (agg.total ? Math.round((n / agg.total) * 100) : 0);
  const blocks = agg.questions.map((q) => {
    if (q.kind === 'choice') {
      const max = Math.max(1, ...q.counts.map((c) => c.count));
      const bars = q.counts.map((c) => `
        <div class="res-row">
          <div class="row"><span>${E(c.label)}</span><span class="muted">${c.count} (${pct(c.count)} %)</span></div>
          <div class="bar-wrap" role="img" aria-label="${E(c.label)}: ${c.count}"><div class="bar" style="width:${Math.round((c.count / max) * 100)}%"></div></div>
        </div>`).join('');
      return `<div class="q"><h2>${E(q.text)}</h2>${bars}</div>`;
    }
    if (q.kind === 'rating') {
      const max = Math.max(1, ...q.buckets.map((b) => b.count));
      const bars = q.buckets.map((b) => `
        <div class="row" style="flex-wrap:nowrap">
          <span style="width:1.6rem;text-align:right">${b.label}</span>
          <div class="bar-wrap" style="flex:1" role="img" aria-label="Bewertung ${b.label}: ${b.count}"><div class="bar" style="width:${Math.round((b.count / max) * 100)}%"></div></div>
          <span class="muted" style="width:2rem">${b.count}</span>
        </div>`).join('');
      return `<div class="q"><h2>${E(q.text)}</h2><p class="muted">Ø ${q.avg === null ? '—' : q.avg.toFixed(2).replace('.', ',')} · ${q.count} Bewertung(en)</p>${bars}</div>`;
    }
    const items = q.texts.filter((t) => t.trim()).length
      ? `<ul class="texts">${q.texts.filter((t) => t.trim()).map((t) => `<li>${E(t)}</li>`).join('')}</ul>`
      : '<p class="muted">Noch keine Freitextantworten.</p>';
    return `<div class="q"><h2>${E(q.text)}</h2>${items}</div>`;
  }).join('');
  res.send(page(req, 'Ergebnisse', `
    <div class="card">
      <h1>${E(s.title)} ${badge(s)}</h1>
      <p class="muted"><strong>${agg.total}</strong> Antwort(en) · nur aggregierte Ergebnisse, keine Zuordnung zu Personen · sichtbar nur für dich · aktualisiert sich alle 10 Sekunden.</p>
      <p class="row noprint"><a class="btn secondary small" href="/manage/${E(s.id)}">Verwalten</a><a class="btn secondary small" href="/manage/${E(s.id)}/export.csv">CSV-Export</a><button type="button" class="btn secondary small" data-print>Drucken</button></p>
    </div>
    ${blocks || '<div class="card"><p class="muted">Es liegen noch keine Antworten vor.</p></div>'}
  `, { scripts: ['/results.js'] }));
});

// ---------- Oeffentliche Teilnahme (anonym) ----------
function findSurveyBySlug(slug) {
  return store.data.surveys.find((s) => s.slug === String(slug || ''));
}

function notFound(req, res) {
  return errorPage(req, res, 404, 'Diese Umfrage existiert nicht (mehr).');
}

app.get('/s/:slug', (req, res) => {
  const s = findSurveyBySlug(req.params.slug);
  if (!s) return notFound(req, res);
  const st = U.statusOf(s);
  const est = Math.ceil(U.estimateSeconds(s) / 60);
  if (st !== 'active') {
    return res.send(page(req, s.title, `
      <div class="card narrow">
        <h1>${E(s.title)}</h1>
        <p class="notice ${st === 'closed' ? 'err' : 'info'}">Diese Umfrage ist <strong>${U.statusLabel(st)}</strong> und kann derzeit nicht ausgefüllt werden.</p>
        <p class="muted">Laufzeit: ${U.timeTag(s.startAt)} → ${U.timeTag(s.endAt)}</p>
      </div>`));
  }
  if (!req.session['pwok_' + s.id]) {
    return res.send(page(req, s.title, `
      <div class="card narrow">
        <h1>${E(s.title)}</h1>
        ${s.description ? `<p class="muted">${E(s.description)}</p>` : ''}
        <p class="notice info">ca. <strong>${est} Min.</strong> · ${s.questions.length} Frage(n) · anonym, Mehrfachteilnahme möglich.</p>
        <form method="post" action="/s/${E(s.slug)}/unlock">
          <label for="pw">Umfrage-Passwort</label>
          <input type="password" id="pw" name="password" required autofocus autocomplete="off">
          ${req.query.err ? '<p class="flash" role="alert">Passwort falsch.</p>' : ''}
          ${req.query.lock ? '<p class="flash" role="alert">Zu viele Fehlversuche. Bitte später erneut versuchen.</p>' : ''}
          <p><button class="btn" type="submit">Umfrage öffnen</button></p>
        </form>
      </div>`));
  }
  res.redirect('/s/' + s.slug + '/take');
});

app.post('/s/:slug/unlock', async (req, res, next) => {
  try {
  const s = findSurveyBySlug(req.params.slug);
  if (!s) return notFound(req, res);
  if (U.statusOf(s) !== 'active') return res.redirect('/s/' + s.slug);
  if (unlockLimiter.blocked(s.id)) return res.redirect('/s/' + s.slug + '?lock=1');
  if (!(await bcrypt.compare(String(req.body.password || '').slice(0, 200), s.passwordHash))) {
    unlockLimiter.fail(s.id);
    schutz.vermerke(req.schutzQuelle, 'abgewiesen');
    return res.redirect('/s/' + s.slug + '?err=1');
  }
  // Nur eine anonyme Freigabe-Markierung in der Sitzung – keine Teilnehmerkennung,
  // die Sitzung ist weder mit einem Konto noch mit der gespeicherten Antwort verknuepft.
  req.session['pwok_' + s.id] = true;
  res.redirect('/s/' + s.slug + '/take');
  } catch (e) { next(e); }
});

app.get('/s/:slug/take', (req, res) => {
  const s = findSurveyBySlug(req.params.slug);
  if (!s) return notFound(req, res);
  if (U.statusOf(s) !== 'active') return res.redirect('/s/' + s.slug);
  if (!req.session['pwok_' + s.id]) return res.redirect('/s/' + s.slug);
  const estSec = U.estimateSeconds(s);
  const qs = s.questions.map((q, i) => {
    const name = 'a_' + E(q.id);
    const opt = (o, type) => `<label><input type="${type}" name="${name}" value="${E(o.id)}"> <span>${E(o.label)}</span></label>`;
    let field;
    if (q.type === 'single') field = (q.options || []).map((o) => opt(o, 'radio')).join('');
    else if (q.type === 'multiple') field = (q.options || []).map((o) => opt(o, 'checkbox')).join('');
    else if (q.type === 'dropdown') field = `<select name="${name}" aria-label="${E(q.text)}"><option value="">— bitte wählen —</option>${(q.options || []).map((o) => `<option value="${E(o.id)}">${E(o.label)}</option>`).join('')}</select>`;
    else if (q.type === 'rating') field = `<div class="rating" role="group" aria-label="${E(q.text)}">${Array.from({ length: 10 }, (_, k) => `<label><input type="radio" name="${name}" value="${k + 1}"> ${k + 1}</label>`).join('')}</div><p class="muted">1 = schlecht, 10 = sehr gut</p>`;
    else field = `<textarea name="${name}" rows="3" maxlength="2000" aria-label="${E(q.text)}"></textarea>`;
    return `<div class="q"${q.required ? ' data-required' : ''}>
      <p class="muted" style="margin:0">Frage ${i + 1} von ${s.questions.length}${q.required ? ' · Pflicht' : ''}</p>
      <h2 style="margin:.15rem 0 .3rem">${E(q.text)}</h2>
      ${q.description ? `<p class="muted">${E(q.description)}</p>` : ''}
      <div class="opts">${field}</div>
    </div>`;
  }).join('');
  res.send(page(req, 'Umfrage ausfüllen', `
    <div class="card">
      <h1>${E(s.title)}</h1>
      ${s.description ? `<p class="muted">${E(s.description)}</p>` : ''}
      <div class="row between"><span id="progLabel" class="muted" aria-live="polite"></span><span id="timeLabel" class="muted"></span></div>
      <div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax="${s.questions.length}" aria-valuenow="0"><div id="progBar" style="width:0%"></div></div>
    </div>
    <form method="post" action="/s/${E(s.slug)}/submit" id="takeForm" novalidate>
      ${qs}
      <div class="card">
        <p id="missingMsg" class="notice err" role="alert" hidden>Bitte beantworte alle Pflichtfragen (rot markiert).</p>
        <button class="btn" type="submit">Antworten absenden</button>
      </div>
    </form>
  `, { scripts: ['/take.js'], bodyAttrs: `data-est="${estSec}"` }));
});

app.post('/s/:slug/submit', (req, res) => {
  const s = findSurveyBySlug(req.params.slug);
  if (!s) return notFound(req, res);
  if (U.statusOf(s) !== 'active') return res.redirect('/s/' + s.slug);
  if (!req.session['pwok_' + s.id]) return res.redirect('/s/' + s.slug);
  if (submitLimiter.blocked(s.id) || responsesOf(s).length >= MAX_ANTWORTEN) {
    return errorPage(req, res, 429, 'Diese Umfrage nimmt gerade keine weiteren Antworten an. Bitte später erneut versuchen.', '/s/' + E(s.slug) + '/take');
  }

  // Werte je Frage lesen; bei nur einem angehakten Kästchen liefert der Parser einen String.
  const raw = (q) => req.body['a_' + q.id];
  const asList = (v) => (Array.isArray(v) ? v : v === undefined ? [] : [v]);
  const missing = s.questions.filter((q) => q.required).filter((q) => {
    if (q.type === 'multiple') return asList(raw(q)).filter((v) => String(v).trim() !== '').length === 0;
    const v = raw(q);
    return v === undefined || Array.isArray(v) || String(v).trim() === '';
  });
  if (missing.length) {
    return errorPage(req, res, 400, `Bitte beantworte alle Pflichtfragen (${missing.length} offen).`, '/s/' + E(s.slug) + '/take');
  }

  // ANONYME Speicherung: nur surveyId + Antworten + Tagesdatum. Weder Benutzer-ID noch IP,
  // Sitzungs-ID, User-Agent oder sonstiges Teilnehmermerkmal – auch nicht als Hash.
  const answers = [];
  for (const q of s.questions) {
    const allowed = new Set((q.options || []).map((o) => o.id));
    let value = raw(q);
    if (q.type === 'multiple') {
      value = [...new Set(asList(value).filter((v) => allowed.has(v)))];
    } else if (q.type === 'single' || q.type === 'dropdown') {
      value = typeof value === 'string' && allowed.has(value) ? value : null;
    } else if (q.type === 'rating') {
      const n = Number(typeof value === 'string' ? value : NaN);
      value = Number.isInteger(n) && n >= 1 && n <= 10 ? n : null;
    } else {
      value = typeof value === 'string' ? value.trim().slice(0, 2000) : '';
    }
    answers.push({ questionId: q.id, value });
  }
  submitLimiter.fail(s.id);
  store.data.responses.push({ surveyId: s.id, answers, at: new Date().toISOString().slice(0, 10) });
  store.save();
  console.log('[answers] Neue anonyme Antwort gespeichert (Inhalt wird nicht protokolliert).');
  res.send(page(req, 'Danke!', `
    <div class="card narrow">
      <p class="notice ok" role="status"><strong>Vielen Dank!</strong> Deine Antwort wurde anonym übermittelt.</p>
      <p class="muted">Sie ist nicht mit deiner Person, IP-Adresse oder deinem Gerät verknüpft. Mehrfachteilnahmen sind erlaubt.</p>
      <p><a class="btn secondary" href="/s/${E(s.slug)}/take">Erneut teilnehmen</a></p>
    </div>`));
});

app.use((req, res) => errorPage(req, res, 404, 'Seite nicht gefunden.', '/'));

app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
  if (res.headersSent) { console.error('[error]', err && err.message); return; }
  // Fehlerhafte Anfragen (z. B. zu groß, kaputte Adresse) sind keine Serverfehler
  const status = Number(err && err.status);
  if (status >= 400 && status < 500) return errorPage(req, res, status, status === 413 ? 'Die Eingabe ist zu groß.' : 'Die Anfrage ist ungültig.', '/');
  console.error('[error]', err && err.message);
  errorPage(req, res, 500, 'Es ist ein interner Fehler aufgetreten.', '/');
});

// Tägliche Sicherung (die letzten 14 bleiben): stündlich prüfen, ob die neueste älter als ein Tag ist.
function autoSicherung() {
  try { if (!sicherung.faellig(DATA_DIR)) return; const n = sicherung.erstelle(DATA_DIR, { behalten: 14 }); console.log('[sicherung] ' + n); } catch (e) { console.error('[sicherung] fehlgeschlagen:', e.message); }
}

if (require.main === module) {
  setTimeout(autoSicherung, 60 * 1000).unref();
  setInterval(autoSicherung, 3600 * 1000).unref();
  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log('[anonymfrage] ' + VERSION + ' laeuft auf 0.0.0.0:' + PORT);
  });
  haerteServer(server);
  // „docker stop“ sofort und sauber beenden (als Prozess 1 würde Node das Signal sonst ignorieren)
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => {
      server.close(() => process.exit(0));
      server.closeIdleConnections();
      setTimeout(() => process.exit(0), 3000).unref();
    });
  }
}

module.exports = { app, store };
