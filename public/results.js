// Ergebnisse alle 10 Sekunden neu laden, solange der Tab sichtbar ist und nichts markiert wird.
(function () {
  setInterval(function () {
    if (document.hidden) return;
    if (String(getSelection()).length) return;
    location.reload();
  }, 10000);
})();
