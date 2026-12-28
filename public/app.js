// Gemeinsames Skript aller Seiten (kein Tracking, keine externen Anfragen).
(function () {
  // Zeitangaben in der Ortszeit des Browsers anzeigen.
  document.querySelectorAll('time[data-fmt]').forEach(function (t) {
    var d = new Date(t.getAttribute('datetime'));
    if (!isNaN(d)) t.textContent = d.toLocaleString('de-DE', { dateStyle: 'short', timeStyle: 'short' });
  });
  // Bestaetigungsabfrage fuer gefaehrliche Formulare.
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) {
      if (!window.confirm(f.getAttribute('data-confirm'))) e.preventDefault();
    });
  });
  document.querySelectorAll('[data-print]').forEach(function (b) { b.addEventListener('click', function () { window.print(); }); });
  // Text in die Zwischenablage kopieren.
  document.querySelectorAll('[data-copy]').forEach(function (b) {
    b.addEventListener('click', function () {
      var el = document.getElementById(b.getAttribute('data-copy'));
      if (!el) return;
      var text = el.textContent;
      var done = function () { var old = b.textContent; b.textContent = 'Kopiert ✓'; setTimeout(function () { b.textContent = old; }, 1500); };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () {});
      else { var r = document.createRange(); r.selectNodeContents(el); var s = getSelection(); s.removeAllRanges(); s.addRange(r); try { document.execCommand('copy'); done(); } catch (e) {} }
    });
  });
  // Design-Auswahl (Fußzeile): sofort anwenden und im Browser merken.
  document.querySelectorAll('select[data-thema]').forEach(function (sel) {
    sel.value = document.documentElement.getAttribute('data-thema') || 'auto';
    sel.addEventListener('change', function () {
      document.documentElement.setAttribute('data-thema', sel.value);
      try { localStorage.setItem('anonymfrage-thema', sel.value); } catch (e) { /* gesperrt */ }
    });
  });
  // Passwortfelder: Auge-Symbol rechts zeigt/verbirgt die Eingabe.
  document.querySelectorAll('input[type="password"]').forEach(function (inp) {
    var wrap = document.createElement('span'); wrap.className = 'pw-wrap';
    var fokus = document.activeElement === inp;
    inp.parentNode.insertBefore(wrap, inp); wrap.appendChild(inp);
    if (fokus) inp.focus();
    var b = document.createElement('button'); b.type = 'button'; b.className = 'pw-auge';
    b.setAttribute('aria-label', 'Passwort anzeigen'); b.setAttribute('aria-pressed', 'false'); b.textContent = '\uD83D\uDC41';
    b.addEventListener('click', function () {
      var zeigen = inp.type === 'password'; inp.type = zeigen ? 'text' : 'password';
      b.setAttribute('aria-pressed', zeigen ? 'true' : 'false');
      b.setAttribute('aria-label', zeigen ? 'Passwort verbergen' : 'Passwort anzeigen');
    });
    wrap.appendChild(b);
  });
})();
