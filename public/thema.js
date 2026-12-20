// Design vor dem ersten Zeichnen setzen (kein Aufblitzen). Gespeichert nur im Browser (localStorage).
(function () {
  var t = 'auto';
  try { t = localStorage.getItem('anonymfrage-thema') || 'auto'; } catch (e) { /* gesperrt */ }
  if (!/^(auto|hell|dunkel|tinte|kreide)$/.test(t)) t = 'auto';
  document.documentElement.setAttribute('data-thema', t);
})();
