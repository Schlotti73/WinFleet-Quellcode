// Einstellungsformulare (settings_edit.html, settings_backup.html): Solange
// „erben“ angekreuzt ist, zeigen die Felder den geerbten Wert und sind
// gesperrt. Ohne Häkchen lassen sie sich ändern; wer es wieder setzt und
// noch einmal wegnimmt, bekommt seinen eigenen Wert zurück.
// Felder tragen data-key (zu welchem Häkchen data-erben sie gehören) und
// data-geerbt: den geerbten Wert, bei Häkchen und Auswahlpunkten 1 oder 0.
// Setzt nur Werte, Sperren und Klassen, nie Styles oder HTML (CSP). Ohne
// Skript bleiben die Felder offen, und der Server prüft (settingsfields.go).
(function () {
  "use strict";
  var form = document.querySelector("form.settings");
  if (!form) return;
  var boxes = Array.prototype.slice.call(form.querySelectorAll("[data-erben]"));
  var own = {}; // eigener Wert je Feld, solange „erben“ sitzt

  function keyOf(box) { return box.getAttribute("data-erben"); }
  function fields(key) {
    return Array.prototype.filter.call(form.querySelectorAll("[data-key]"), function (el) { return el.getAttribute("data-key") === key; });
  }
  function ticks(el) { return el.type === "checkbox" || el.type === "radio"; }
  function read(el) { return ticks(el) ? el.checked : el.value; }
  function write(el, v) { if (ticks(el)) el.checked = v; else el.value = v; }
  function inherited(el) {
    var v = el.getAttribute("data-geerbt");
    return ticks(el) ? v === "1" : v;
  }

  function lock(box) {
    var on = box.checked, hint = box.getAttribute("data-hinweis");
    fields(keyOf(box)).forEach(function (el) {
      var label = el.closest("label") || el;
      el.disabled = on;
      label.classList.toggle("inherited", on);
      if (on) label.title = hint; else label.removeAttribute("title");
    });
  }

  form.addEventListener("change", function (e) {
    var box = e.target, key = box.getAttribute && box.getAttribute("data-erben");
    if (!key) return;
    var list = fields(key);
    if (box.checked) {
      own[key] = list.map(read);
      list.forEach(function (el) { write(el, inherited(el)); });
    } else if (own[key]) {
      list.forEach(function (el, i) { write(el, own[key][i]); });
    }
    lock(box);
  });

  // Gesperrte Felder schickt der Browser nicht mit. Der Server soll aber
  // sehen, dass sie unverändert sind; deshalb für das Absenden kurz offen.
  form.addEventListener("submit", function () {
    boxes.forEach(function (box) { fields(keyOf(box)).forEach(function (el) { el.disabled = false; }); });
    setTimeout(function () { boxes.forEach(lock); }, 0);
  });

  // Beim Laden, nach „Zurück“ und nach einer Meldung: Weicht ein Wert trotz
  // Häkchen vom geerbten ab, stammt er vom Nutzer; er soll nicht verschwinden.
  function sync() {
    boxes.forEach(function (box) {
      if (box.checked && fields(keyOf(box)).some(function (el) { return read(el) !== inherited(el); })) box.checked = false;
      lock(box);
    });
  }
  sync();
  window.addEventListener("pageshow", sync);
})();
