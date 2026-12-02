/* Kripta — contatori di download. I numeri arrivano da /api/downloads (site/serve.py);
   se il sito è aperto da file:// o senza il server, i contatori restano nascosti. */
(function () {
  'use strict';
  if (location.protocol !== 'http:' && location.protocol !== 'https:') return;
  var lang = document.documentElement.lang || 'en';
  var fmt = function (n) { try { return new Intl.NumberFormat(lang).format(n); } catch (_) { return String(n); } };
  function apply(data) {
    var files = (data && data.files) || {};
    var nodes = document.querySelectorAll('.dlc[data-f]');
    for (var i = 0; i < nodes.length; i++) {
      var n = files[nodes[i].getAttribute('data-f')] || 0;
      nodes[i].textContent = '↓ ' + fmt(n);
      nodes[i].hidden = false;
    }
    var tot = document.getElementById('dl-total');
    if (tot) { tot.querySelector('b').textContent = fmt(data.total || 0); tot.hidden = false; }
  }
  function load() {
    fetch('../api/downloads', { cache: 'no-store' })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(apply)
      .catch(function () {});
  }
  load();
  // Dopo un clic su un download, aggiorna i numeri.
  document.addEventListener('click', function (ev) {
    var a = ev.target.closest && ev.target.closest('a[download]');
    if (a) setTimeout(load, 1500);
  });
})();
