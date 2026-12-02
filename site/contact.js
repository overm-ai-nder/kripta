// Modulo contatti: invia a /api/contact (JSON, allegato in base64). Nessun dato salvato sul sito.
// I testi dei messaggi sono negli attributi data-* del <form id="contact-form">.
// Le pagine che ridisegnano il modulo (cambio lingua) richiamano window.bnContact().
(function () {
 function init() {
  var form = document.getElementById("contact-form");
  if (!form || !window.fetch || form.dataset.ready) return;
  form.dataset.ready = "1";
  var MAX_FILE = 3 * 1024 * 1024;
  var EXT = /\.(pdf|png|jpe?g|gif|webp|zip|xml|txt|log)$/i;
  var otherBox = form.querySelector("[data-other]");
  var status = form.querySelector(".cf-status");
  var submit = form.querySelector('button[type="submit"]');
  function msg(k) { return form.getAttribute("data-" + k) || ""; }
  function show(text, cls) { status.innerHTML = text; status.className = "cf-status" + (cls ? " " + cls : ""); }
  form.topic.addEventListener("change", function () {
    otherBox.hidden = form.topic.value !== "other";
    form.other.required = !otherBox.hidden;
  });
  form.file.addEventListener("change", function () {
    var f = form.file.files[0];
    show(f && (f.size > MAX_FILE || !EXT.test(f.name)) ? msg("err-file") : "", "err");
  });
  form.addEventListener("submit", function (e) {
    e.preventDefault();
    var other = form.other.value.trim();
    var topic = form.topic.value === "other" ? (other ? "other" : "") : form.topic.value;
    if ((form.to && !form.to.value) || !form.email.checkValidity() || !topic || !form.subject.value.trim() || !form.message.value.trim()) {
      return show(msg("err-fields"), "err");
    }
    var f = form.file.files[0];
    if (f && (f.size > MAX_FILE || !EXT.test(f.name))) return show(msg("err-file"), "err");
    submit.disabled = true;
    show(msg("sending"));
    var payload = {
      email: form.email.value.trim(), topic: topic, other: other, subject: form.subject.value.trim(), message: form.message.value,
      lang: document.documentElement.lang, website: form.website.value, to: form.to ? form.to.value : undefined,
    };
    new Promise(function (resolve, reject) {
      if (!f) return resolve(null);
      var r = new FileReader();
      r.onload = function () { resolve({ name: f.name, data: String(r.result).split(",")[1] || "" }); };
      r.onerror = reject;
      r.readAsDataURL(f);
    }).then(function (file) {
      payload.file = file;
      return fetch("/api/contact", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    }).then(function (r) {
      return r.json().then(function (j) { return { ok: r.ok, error: j.error }; });
    }).then(function (res) {
      if (res.ok) { form.reset(); otherBox.hidden = true; show(msg("ok"), "ok"); }
      else show(msg(res.error === "file" ? "err-file" : res.error === "fields" ? "err-fields" : "err"), "err");
    }).catch(function () {
      show(msg("err"), "err");
    }).then(function () { submit.disabled = false; });
  });
 }
 window.bnContact = init;
 if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();
