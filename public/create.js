// Umfrage-Editor: Fragen dynamisch hinzufuegen, verschieben, entfernen.
(function () {
  var form = document.getElementById('surveyForm');
  var container = document.getElementById('questions');
  var typeLabels = { single: 'Einfachauswahl', multiple: 'Mehrfachauswahl', dropdown: 'Dropdown', rating: 'Bewertung 1–10', text: 'Freitext' };
  var qIndex = 0;

  // Zeitzone und sinnvolle Vorgaben in Ortszeit setzen.
  function local(d) { var o = new Date(d.getTime() - d.getTimezoneOffset() * 60000); return o.toISOString().slice(0, 16); }
  var start = document.getElementById('startAt');
  var end = document.getElementById('endAt');
  if (!start.value) start.value = local(new Date());
  if (!end.value) end.value = local(new Date(Date.now() + 7 * 86400000));
  // Je Zeitpunkt ein eigener Versatz: Zwischen Start und Ende kann die Zeitumstellung liegen.
  function versatz(feld) { var d = new Date(feld.value); return String((isNaN(d) ? new Date() : d).getTimezoneOffset()); }
  function setTz() { document.getElementById('tz').value = versatz(start); document.getElementById('tzEnd').value = versatz(end); }

  function el(tag, attrs, text) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (text) e.textContent = text;
    return e;
  }
  function field(labelText, input) { var wrap = document.createElement('div'); wrap.appendChild(el('label', {}, labelText)); wrap.appendChild(input); return wrap; }

  function renumber() {
    var boxes = container.querySelectorAll('.q');
    boxes.forEach(function (b, i) { b.querySelector('[data-no]').textContent = (i + 1) + '. ' + typeLabels[b.dataset.type]; });
    document.getElementById('emptyHint').hidden = boxes.length > 0;
  }

  function addQuestion(type) {
    qIndex++;
    var qid = 'q' + qIndex;
    var box = el('div', { 'class': 'q' });
    box.dataset.type = type;
    var head = el('div', { 'class': 'row between' });
    head.appendChild(el('strong', { 'data-no': '' }));
    var tools = el('span', { 'class': 'row' });
    [['▲', 'up', 'Nach oben', 'secondary'], ['▼', 'down', 'Nach unten', 'secondary'], ['Entfernen', 'del', 'Frage entfernen', 'danger']].forEach(function (b) {
      tools.appendChild(el('button', { type: 'button', 'class': 'btn small ' + b[3], 'data-act': b[1], 'aria-label': b[2] }, b[0]));
    });
    head.appendChild(tools);
    box.appendChild(head);
    box.appendChild(el('input', { type: 'hidden', name: 'questions[' + qid + '][type]', value: type }));
    box.appendChild(field('Fragetext *', el('input', { type: 'text', name: 'questions[' + qid + '][text]', required: '', maxlength: '500' })));
    box.appendChild(field('Beschreibung (optional)', el('input', { type: 'text', name: 'questions[' + qid + '][description]', maxlength: '1000' })));
    if (type !== 'rating' && type !== 'text') {
      var ta = el('textarea', { name: 'questions[' + qid + '][optionsText]', rows: '3', placeholder: 'Option A\nOption B', 'data-opts': '' });
      box.appendChild(field('Antwortoptionen (eine pro Zeile, mindestens 2) *', ta));
    }
    if (type === 'rating') box.appendChild(el('p', { 'class': 'muted' }, 'Skala 1 (schlecht) bis 10 (sehr gut).'));
    var req = el('label', { 'class': 'inline' });
    req.appendChild(el('input', { type: 'checkbox', name: 'questions[' + qid + '][required]' }));
    req.appendChild(document.createTextNode('Pflichtfeld'));
    box.appendChild(req);
    container.appendChild(box);
    renumber();
    return box;
  }

  container.addEventListener('click', function (e) {
    var b = e.target.closest('[data-act]');
    if (!b) return;
    var box = b.closest('.q');
    var act = b.getAttribute('data-act');
    if (act === 'del') container.removeChild(box);
    if (act === 'up' && box.previousElementSibling) container.insertBefore(box, box.previousElementSibling);
    if (act === 'down' && box.nextElementSibling) container.insertBefore(box.nextElementSibling, box);
    renumber();
  });
  document.querySelectorAll('[data-add]').forEach(function (b) {
    b.addEventListener('click', function () {
      var box = addQuestion(b.getAttribute('data-add'));
      box.querySelector('input[type=text]').focus();
    });
  });

  var cp = document.getElementById('customPw');
  // Ausgeblendet = abgeschaltet: Ein zu kurzes, verborgenes Passwort darf das Absenden nicht unsichtbar verhindern.
  function setPw() {
    var custom = form.querySelector('input[name=pwMode]:checked').value === 'custom';
    var feld = cp.querySelector('input');
    cp.hidden = !custom;
    feld.required = custom;
    feld.disabled = !custom;
  }
  document.querySelectorAll('input[name=pwMode]').forEach(function (r) { r.addEventListener('change', setPw); });
  setPw();

  form.addEventListener('submit', function (e) {
    setTz();
    var boxes = container.querySelectorAll('.q');
    var msg = '';
    if (!boxes.length) msg = 'Bitte mindestens eine Frage hinzufügen.';
    boxes.forEach(function (b) {
      var ta = b.querySelector('[data-opts]');
      if (!ta) return;
      var n = ta.value.split(/\r?\n/).filter(function (l) { return l.trim(); }).length;
      ta.setCustomValidity(n < 2 ? 'Mindestens 2 Optionen, eine pro Zeile.' : '');
    });
    if (msg) { e.preventDefault(); alert(msg); return; }
    if (!form.checkValidity()) { e.preventDefault(); form.reportValidity(); }
  });

  addQuestion('single');
})();
