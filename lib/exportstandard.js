'use strict';
// Standard „Export, Verschlüsselung, 2FA“ (AppFactory 3.19): Einrichtung von Schlüssel und Wortfolge, vollständiger Export.
const ev = require('./export-verschluesselung');
const { csvCell } = require('./util');

const wartend = new Map(); // Benutzer-ID → { schluessel, wortfolge, bis } (nur im Speicher, nie gespeichert)
const GUELTIG_MS = 15 * 60 * 1000;

function einrichtungVorbereiten(userId) {
  const e = ev.einrichten();
  wartend.set(userId, { ...e, bis: Date.now() + GUELTIG_MS });
  return e;
}

/** Die Wörter wurden korrekt abgeschrieben → Datensatz zurückgeben (zum Speichern), sonst null. */
function einrichtungBestaetigen(userId, eingabe) {
  const w = wartend.get(userId);
  if (!w || Date.now() > w.bis) { wartend.delete(userId); return { fehler: 'abgelaufen' }; }
  const n = ev.normalisiereWortfolge(eingabe);
  if (!n || n.join(' ') !== w.wortfolge.join(' ')) return { fehler: 'falsch' };
  wartend.delete(userId);
  return { datensatz: w.datensatz };
}

const sicher = (t) => String(t == null ? '' : t).replace(/[\\/:*?"<>|\r\n]+/g, '_').slice(0, 60);

function liesmich(version, erzeugt) {
  return `Anonymfrage – vollständiger Export
Version ${version}, erzeugt am ${erzeugt}

Inhalt
  konten/            Benutzerkonten (Name, Rolle, Erstellungsdatum, ob 2FA aktiv). Passwort-Prüfwerte und 2FA-Geheimnisse sind absichtlich nicht enthalten.
  umfragen/          Alle Umfragen als Tabelle (CSV, JSON) mit Fragen und Antwortmöglichkeiten.
  antworten/         Je Umfrage ein Ordner mit allen Antworten als CSV (lesbar, mit Klartext der Auswahl) und JSON (Rohdaten).
  einstellungen.json Einstellungen der Verwaltung (ohne Schlüsselmaterial).

Öffnen
  Die ZIP-Datei ist mit AES-256 verschlüsselt. Das Passwort ist der Entschlüsselungsschlüssel, den die Verwaltung beim
  Einrichten angezeigt hat. Geeignete Programme: 7-Zip, WinZip, Keka, The Unarchiver (das eingebaute Entpacken von Windows
  kann AES-Dateien nicht öffnen). CSV-Dateien öffnen in Excel/LibreOffice (UTF-8, Trennzeichen Semikolon).

Hinweis
  Ist der Schlüssel verloren, lässt er sich mit den 12 Wiederherstellungs-Wörtern zurückholen. Sind Schlüssel und Wörter
  verloren, kann diese Datei nicht mehr geöffnet werden; aus dem laufenden System lässt sich dann ein neuer Export erzeugen.
`;
}

/** CSV mit BOM und Semikolon. Zeilen sind Listen (nicht nach Spaltennamen), damit gleichlautende Fragen erhalten bleiben. */
function csv(kopf, zeilen) {
  return '\ufeff' + [kopf, ...zeilen].map((z) => z.map(csvCell).join(';')).join('\r\n') + '\r\n';
}
function tabelle(name, zeilen) {
  const kopf = [...new Set(zeilen.flatMap((z) => Object.keys(z)))];
  const text = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : v);
  return [
    { name: `${name}/${name}.csv`, daten: csv(kopf, zeilen.map((z) => kopf.map((k) => text(z[k])))) },
    { name: `${name}/${name}.json`, daten: JSON.stringify(zeilen, null, 2) },
  ];
}

/** Alle Daten als Einträge für ev.zipStuecke. */
function eintraege(store, version) {
  const d = store.data;
  const name = (id) => (d.users.find((u) => u.id === id) || {}).username || '';
  const konten = d.users.map((u) => ({ id: u.id, benutzername: u.username, rolle: u.role, erstellt: u.createdAt || '', zweiFaktor: !!(u.totp && u.totp.on) }));
  const umfragen = d.surveys.map((s) => ({
    id: s.id, titel: s.title, beschreibung: s.description || '', besitzer: name(s.ownerId), link: s.slug,
    beginn: s.startAt, ende: s.endAt, erstellt: s.createdAt || '', fragen: s.questions,
  }));
  const settings = { ...(d.settings || {}) };
  delete settings.exportSchluessel;
  const aus = [
    { name: 'LIESMICH.txt', daten: liesmich(version, new Date().toISOString().slice(0, 10)) },
    ...tabelle('konten', konten),
    ...tabelle('umfragen', umfragen),
    { name: 'einstellungen.json', daten: JSON.stringify(settings, null, 2) },
  ];
  d.surveys.forEach((s, i) => {
    const ordner = `antworten/${String(i + 1).padStart(3, '0')}-${sicher(s.title)}`;
    const rs = d.responses.filter((r) => r.surveyId === s.id);
    const label = (q, id) => { const o = (q.options || []).find((x) => x.id === id); return o ? o.label : ''; };
    const zeilen = rs.map((r) => {
      const z = [String(r.at || '').slice(0, 10)];
      for (const q of s.questions) {
        const a = (r.answers || []).find((x) => x.questionId === q.id);
        let v = a ? a.value : '';
        if (['single', 'multiple', 'dropdown'].includes(q.type)) v = Array.isArray(v) ? v.map((x) => label(q, x)).join(' | ') : (v ? label(q, v) : '');
        z.push(v);
      }
      return z;
    });
    aus.push({ name: `${ordner}/antworten.csv`, daten: csv(['Datum', ...s.questions.map((q) => q.text)], zeilen) });
    aus.push({ name: `${ordner}/antworten-rohdaten.json`, daten: JSON.stringify({ umfrage: s.id, titel: s.title, fragen: s.questions, antworten: rs }, null, 2) });
  });
  return aus;
}

module.exports = { einrichtungVorbereiten, einrichtungBestaetigen, eintraege };
