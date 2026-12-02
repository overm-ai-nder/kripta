// Banner e preferenze cookie (uguali su tutti i siti bytenooks). Il sito usa solo memoria tecnica
// (questa scelta e, dove c'è, la lingua): le categorie facoltative sono predisposte ma non attivano nulla.
// Le pagine che ridisegnano il banner (cambio lingua) richiamano window.bnConsent().
(function () {
  var KEY = "bn-consent";
  var $ = function (id) { return document.getElementById(id); };
  function read() { try { return JSON.parse(localStorage.getItem(KEY) || "null"); } catch (e) { return null; } }
  function hide() { if ($("cookie-banner")) $("cookie-banner").hidden = true; if ($("cookie-modal")) $("cookie-modal").hidden = true; }
  function save(p) {
    p.necessary = true; p.date = new Date().toISOString(); p.v = 1;
    try { localStorage.setItem(KEY, JSON.stringify(p)); } catch (e) { /* memoria non disponibile: il banner ricomparirà */ }
    hide();
  }
  function openPrefs() {
    var modal = $("cookie-modal");
    if (!modal) return;
    var p = read() || {};
    modal.querySelectorAll("input[data-cat]").forEach(function (i) {
      var c = i.getAttribute("data-cat"); i.checked = c === "necessary" ? true : !!p[c];
    });
    modal.hidden = false;
    var b = modal.querySelector("button"); if (b) b.focus();
  }
  function fromModal() {
    var p = {};
    $("cookie-modal").querySelectorAll("input[data-cat]").forEach(function (i) { p[i.getAttribute("data-cat")] = i.checked; });
    save(p);
  }
  function init() { var b = $("cookie-banner"); if (b && !read()) b.hidden = false; }
  window.bnConsent = init;
  document.addEventListener("click", function (ev) {
    var modal = $("cookie-modal");
    var b = ev.target.closest && ev.target.closest("[data-consent]");
    if (!b) { if (modal && ev.target === modal) modal.hidden = true; return; }
    var a = b.getAttribute("data-consent");
    if (a === "all") save({ statistics: true, marketing: true });
    else if (a === "necessary") save({ statistics: false, marketing: false });
    else if (a === "prefs") { ev.preventDefault(); openPrefs(); }
    else if (a === "save") fromModal();
    else if (a === "close" && modal) modal.hidden = true;
  });
  document.addEventListener("keydown", function (ev) { if (ev.key === "Escape" && $("cookie-modal")) $("cookie-modal").hidden = true; });
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();
