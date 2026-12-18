// Sammelt Fragen aus flachen Formularfeldern (questions[<id>][<feld>]).
// Sicher gegen Prototype Pollution: Karte ohne Prototyp, reservierte Namen werden ignoriert.
const FELD = /^questions\[([\w-]{1,40})\]\[(type|text|description|required|optionsText)\]$/;
const GESPERRT = new Set(['__proto__', 'constructor', 'prototype']);

function sammleFragen(body) {
  const karte = Object.create(null);
  const reihenfolge = [];
  for (const key of Object.keys(body || {})) {
    const m = key.match(FELD);
    if (!m || GESPERRT.has(m[1])) continue;
    if (!karte[m[1]]) { reihenfolge.push(m[1]); karte[m[1]] = Object.create(null); }
    karte[m[1]][m[2]] = body[key];
  }
  return reihenfolge.map((k) => karte[k]);
}

module.exports = { sammleFragen };
