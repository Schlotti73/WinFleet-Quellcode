// Countdown bis zur Abmeldung im Kopf jeder Seite. Bei 0 fragt das Skript
// beim Server nach, ob die Sitzung wirklich abgelaufen ist (ein anderer Tab
// kann sie verlängert haben), und meldet sonst über das Abmelde-Formular ab.
// Nachfragen tragen X-WinFleet-Refresh und zählen nicht als Aktivität; der
// Knopf „Verlängern“ fragt ohne den Kopf und verlängert damit die Sitzung.
//
// Wer sich in einem anderen Tab neu angemeldet hat, bekommt hier das Token
// der neuen Sitzung in alle Formulare; sonst wiese der Server sie ab. Läuft
// inzwischen eine andere Version, lädt refresh.js die Seite neu.
(function () {
  "use strict";
  var box = document.getElementById("session-left");
  var form = document.getElementById("logout-form");
  if (!box || !form || !window.fetch) return;
  var btn = document.getElementById("session-extend");
  var WARN = 5 * 60; // ab hier Hinweis und Knopf
  var RESYNC = 5 * 60 * 1000; // sichtbare Seite gleicht so oft ab
  var ends = Date.now() + (parseInt(box.getAttribute("data-left"), 10) || 0) * 1000;
  var busy = false, leaving = false;

  function left() { return Math.max(0, Math.ceil((ends - Date.now()) / 1000)); }
  function fmt(s) { return Math.floor(s / 60) + ":" + ("0" + (s % 60)).slice(-2); }

  function adopt(csrf) {
    if (!csrf) return;
    var f = document.querySelectorAll('input[name="csrf"]');
    for (var i = 0; i < f.length; i++) if (f[i].value !== csrf) f[i].value = csrf;
  }

  function logout() {
    if (leaving) return;
    leaving = true;
    box.textContent = "Sitzung abgelaufen, melde ab …";
    form.submit();
  }

  // sync holt die Restzeit vom Server. extend: als Aktivität zählen.
  // atZero: bei abgelaufener Sitzung abmelden.
  function sync(extend, atZero) {
    if (busy || leaving) return;
    busy = true;
    var headers = extend ? {} : { "X-WinFleet-Refresh": "1" };
    fetch("/sitzung", { headers: headers, cache: "no-store", credentials: "same-origin" })
      .then(function (r) {
        // Abgelaufene Sitzung: Weiterleitung zur Anmeldung.
        if (r.redirected || !r.ok) throw new Error("abgelaufen");
        return r.json();
      })
      .then(function (d) {
        ends = Date.now() + (d.left || 0) * 1000;
        adopt(d.csrf);
        if (window.wfNewServer) window.wfNewServer(d.version);
        busy = false;
        if (d.left <= 0 && atZero) logout();
        tick();
      })
      .catch(function () {
        busy = false;
        // Auch ohne Antwort (Server aus): Bei 0 ist die Sitzung abgelaufen.
        if (atZero) logout();
      });
  }

  function tick() {
    if (leaving) return;
    var s = left();
    box.textContent = "Abmeldung in " + fmt(s);
    var warn = s <= WARN;
    box.classList.toggle("warn", warn);
    if (btn) btn.hidden = !warn;
    if (s === 0) sync(false, true);
  }

  if (btn) btn.addEventListener("click", function () { sync(true, false); });
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) sync(false, left() === 0);
  });
  // Zwei Fenster nebeneinander wechseln nur den Fokus, „Zurück“ im Browser
  // zeigt eine alte Seite.
  window.addEventListener("focus", function () { sync(false, left() === 0); });
  window.addEventListener("pageshow", function (e) { if (e.persisted) sync(false, left() === 0); });
  setInterval(tick, 1000);
  setInterval(function () { if (!document.hidden) sync(false, false); }, RESYNC);
  tick();
})();
