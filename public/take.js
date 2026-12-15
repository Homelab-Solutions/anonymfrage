// Teilnahme-Seite: Fortschritt anzeigen und Pflichtfragen vor dem Absenden pruefen.
(function () {
  var form = document.getElementById('takeForm');
  var boxes = Array.prototype.slice.call(document.querySelectorAll('.q[data-required]'));
  var all = Array.prototype.slice.call(document.querySelectorAll('.q'));
  var label = document.getElementById('progLabel');
  var bar = document.getElementById('progBar');
  var timeLabel = document.getElementById('timeLabel');
  var est = Number(document.body.getAttribute('data-est')) || 0;

  function answered(b) {
    var inputs = b.querySelectorAll('input,select,textarea');
    for (var i = 0; i < inputs.length; i++) {
      var el = inputs[i];
      if (el.type === 'checkbox' || el.type === 'radio') { if (el.checked) return true; }
      else if (String(el.value || '').trim() !== '') return true;
    }
    return false;
  }
  function update() {
    var n = all.filter(answered).length;
    label.textContent = 'Beantwortet: ' + n + ' von ' + all.length + ' Fragen';
    bar.style.width = Math.round((n / all.length) * 100) + '%';
    bar.parentNode.setAttribute('aria-valuenow', String(n));
    var rem = Math.max(1, Math.round(((all.length - n) / all.length) * est / 60));
    timeLabel.textContent = n === all.length ? 'Fertig zum Absenden' : 'Noch ca. ' + rem + ' Min.';
    boxes.forEach(function (b) { if (answered(b)) b.classList.remove('missing'); });
  }
  form.addEventListener('input', update);
  form.addEventListener('change', update);
  form.addEventListener('submit', function (e) {
    var firstMissing = null;
    boxes.forEach(function (b) {
      if (!answered(b)) { b.classList.add('missing'); if (!firstMissing) firstMissing = b; }
    });
    if (firstMissing) {
      e.preventDefault();
      firstMissing.scrollIntoView({ behavior: 'smooth', block: 'center' });
      var msg = document.getElementById('missingMsg');
      msg.hidden = false;
    }
  });
  update();
})();
