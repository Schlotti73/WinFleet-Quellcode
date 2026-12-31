// Aktualisiert markierte Abschnitte einer Seite (data-live mit id), sobald
// der Server über /live meldet, dass sich etwas geändert haben kann. Die
// Seite wird dafür normal neu geladen und vom Server mit html/template
// gerendert, das alles von den PCs maskiert; übernommen werden nur ganze
// Abschnitte mit gleicher id. Abschnitte, in denen gerade etwas markiert
// oder eingegeben ist, bleiben unberührt; enthalten sie selbst Abschnitte,
// werden die übrigen davon getauscht. Der Fokus auf einem Link oder Knopf
// hält nichts fest, er wandert in den neuen Abschnitt mit. Das Nachladen zählt
// nicht als Aktivität der Sitzung (Kopf X-WinFleet-Refresh).
//
// Eine Seite, die auf ein Formular antwortet, nennt in data-refresh an main
// die Adresse zum Nachladen; ihre eigene kennt nur POST. War die Verbindung
// weg, etwa beim Server-Update, verbindet sich das Skript neu und lädt nach.
// Läuft dann eine andere Version, lädt es die ganze Seite neu: Menü, Skripte
// und Formulare stammen sonst noch vom alten Server.
(function () {
  "use strict";
  var main = document.querySelector("main[data-refresh]");
  var url = main ? main.getAttribute("data-refresh") : location.href;
  var version = document.documentElement.getAttribute("data-version") || "";
  var outdated = false;

  // started: Auf der Seite ist etwas eingegeben, das ein Neuladen verlöre.
  function started() {
    var a = document.activeElement;
    if (a && typing(a) && document.contains(a)) return true;
    var f = document.querySelectorAll("main input, main select, main textarea");
    for (var i = 0; i < f.length; i++) if (changed(f[i])) return true;
    return false;
  }
  // sending: Ein Formular ist abgeschickt, die Antwort steht aus (ui.js). Ein
  // Neuladen bräche die Anfrage ab, ein Tausch gäbe den Knopf wieder frei.
  function sending() { return !!window.wfPending && window.wfPending(); }
  // newServer vergleicht die Version des Servers mit der der Seite. Mit
  // angefangenen Eingaben wartet das Neuladen bis zur nächsten Meldung.
  // session.js ruft es auf Seiten ohne eigene Verbindung auf.
  function newServer(v) {
    if (v) outdated = !!version && v !== version;
    if (!outdated || document.hidden || started() || sending()) return;
    outdated = false;
    if (main) location.replace(url);
    else location.reload();
  }
  window.wfNewServer = newServer;

  if (!window.EventSource || !window.fetch || !window.DOMParser) return;
  if (!document.querySelector("[data-live][id]")) return;

  var busy = false, again = false, missed = false, lost = false, ended = false, pressed = false, src;
  var headers = { "X-WinFleet-Refresh": "1" };

  function changed(e) {
    var tag = e.tagName;
    if (tag === "SELECT") {
      var o = e.options, i;
      if (!e.multiple) {
        // Ohne Option mit selected wählt der Browser selbst die erste
        // nicht gesperrte; das ist keine Eingabe. Sonst gälte etwa die
        // PC-Liste mit „Markierte PCs in Gruppe …“ dauerhaft als in Benutzung.
        var def = -1;
        for (i = 0; i < o.length; i++) if (o[i].defaultSelected) def = i;
        for (i = 0; def < 0 && i < o.length; i++) if (!o[i].disabled) def = i;
        return e.selectedIndex !== def;
      }
      for (i = 0; i < o.length; i++) {
        if (o[i].selected !== o[i].defaultSelected) return true;
      }
      return false;
    }
    if (tag === "TEXTAREA") return e.value !== e.defaultValue;
    if (e.type === "checkbox" || e.type === "radio") return e.checked !== e.defaultChecked;
    if (e.type === "hidden") return false;
    return e.value !== e.defaultValue;
  }

  // typing: ein Feld, in das man schreibt oder in dem man auswählt. Knöpfe
  // und Häkchen gehören nicht dazu; ein geändertes Häkchen findet changed.
  function typing(e) {
    if (e.tagName === "TEXTAREA" || e.tagName === "SELECT") return true;
    return e.tagName === "INPUT" && !/^(checkbox|radio|button|submit|reset|hidden)$/.test(e.type);
  }

  // In Benutzung: ein Eingabefeld mit Fokus oder ein geändertes Feld. Der
  // Fokus auf einem Link oder Knopf zählt nicht, er bliebe nach einem Klick
  // mit Strg sonst stehen und hielte den Abschnitt dauerhaft fest (keep).
  function inUse(el) {
    var a = document.activeElement;
    if (a && el.contains(a) && typing(a)) return true;
    var fields = el.querySelectorAll("input, select, textarea");
    for (var i = 0; i < fields.length; i++) {
      if (changed(fields[i])) return true;
    }
    return false;
  }

  // same beschreibt ein fokussierbares Element so, dass es sich im neuen
  // Abschnitt wiederfinden lässt.
  function same(e) {
    return [e.tagName, e.id, e.name || "", e.getAttribute("href") || "", e.value || "", e.tagName === "INPUT" ? "" : e.textContent.trim()].join("|");
  }

  // keep überträgt offene details (mit id) und den Fokus vom alten auf den
  // neuen Abschnitt. Gibt es das Element dort nicht mehr, geht der Fokus weg.
  function keep(old, node) {
    var open = old.querySelectorAll("details[open][id]");
    for (var i = 0; i < open.length; i++) {
      var d = node.querySelector("#" + CSS.escape(open[i].id));
      if (d && d.tagName === "DETAILS") d.open = true;
    }
    var a = document.activeElement, target = null, nth = 0;
    if (!a || a === document.body || !old.contains(a)) return;
    if (a.tagName === "SUMMARY" && a.parentElement.id) {
      var box = node.querySelector("#" + CSS.escape(a.parentElement.id));
      target = box && box.querySelector("summary");
    } else {
      var key = same(a), was = old.querySelectorAll(a.tagName), now = node.querySelectorAll(a.tagName);
      for (i = 0; i < was.length && was[i] !== a; i++) if (same(was[i]) === key) nth++;
      for (i = 0; i < now.length && !target; i++) if (same(now[i]) === key && nth-- === 0) target = now[i];
    }
    if (target) setTimeout(function () { if (document.contains(target)) target.focus({ preventScroll: true }); }, 0);
  }

  // Die Abschnitte direkt unter root (ohne weiteren Abschnitt dazwischen).
  function sections(root) {
    var all = root.querySelectorAll("[data-live][id]"), out = [];
    for (var i = 0; i < all.length; i++) {
      var up = all[i].parentElement && all[i].parentElement.closest("[data-live][id]");
      if (root === document ? !up : up === root) out.push(all[i]);
    }
    return out;
  }

  // update tauscht einen Abschnitt. Ist er in Benutzung, kommen seine
  // inneren Abschnitte einzeln dran, etwa die Zeilen der PC-Liste: Ein
  // markierter PC hält dann nur seine eigene Zeile fest.
  function update(el, doc) {
    var fresh = doc.getElementById(el.id);
    if (!fresh || !fresh.hasAttribute("data-live")) return;
    if (inUse(el)) {
      var inner = sections(el);
      for (var i = 0; i < inner.length; i++) update(inner[i], doc);
      return;
    }
    var node = document.importNode(fresh, true);
    keep(el, node);
    if (!node.isEqualNode(el)) el.replaceWith(node);
  }

  function apply(html) {
    var doc = new DOMParser().parseFromString(html, "text/html");
    var list = sections(document);
    for (var i = 0; i < list.length; i++) update(list[i], doc);
  }

  function refresh() {
    newServer();
    if (document.hidden) { missed = true; return; }
    if (pressed || sending()) { missed = true; return; }
    if (busy) { again = true; return; }
    busy = true;
    fetch(url, { credentials: "same-origin", cache: "no-store", headers: headers })
      .then(function (res) {
        // Umgeleitet heißt meist: Sitzung abgelaufen. Dann nicht weiter
        // nachladen; der nächste Klick führt zur Anmeldung.
        if (res.redirected || !res.ok) {
          if (res.redirected) { ended = true; src.close(); }
          return null;
        }
        return res.text();
      })
      .then(function (html) {
        if (!html) return;
        if (pressed || sending()) missed = true;
        else apply(html);
      })
      .catch(function () { /* Netz weg: beim nächsten Signal erneut */ })
      .then(function () {
        busy = false;
        if (again) { again = false; refresh(); }
      });
  }

  function catchUp() {
    if (!document.hidden && missed) { missed = false; refresh(); }
  }
  document.addEventListener("visibilitychange", catchUp);
  // Zwischen Drücken und Loslassen nichts tauschen, sonst ginge der Klick
  // ins Leere.
  document.addEventListener("pointerdown", function () { pressed = true; }, true);
  ["pointerup", "pointercancel"].forEach(function (n) {
    document.addEventListener(n, function () {
      setTimeout(function () { pressed = false; catchUp(); }, 100);
    }, true);
  });
  // Nach einem Abriss verbindet sich der Browser meist selbst neu, nach einer
  // Fehlerantwort oder je nach Browser aber nicht (CLOSED). onopen lädt dann
  // nach, was in der Lücke geschah.
  function connect() {
    src = new EventSource("/live");
    src.onmessage = refresh;
    src.addEventListener("version", function (e) { newServer(e.data); });
    src.onopen = function () { if (lost) { lost = false; refresh(); } };
    src.onerror = function () {
      lost = true;
      if (src.readyState === EventSource.CLOSED && !ended) setTimeout(retry, 10000);
    };
  }
  // retry verbindet neu, sobald der Server antwortet; nicht nach dem Ende der
  // Sitzung (Umleitung zur Anmeldung).
  function retry() {
    if (ended) return;
    fetch(url, { credentials: "same-origin", cache: "no-store", headers: headers }).then(function (res) {
      if (res.redirected) ended = true;
      else connect();
    }, function () { setTimeout(retry, 10000); });
  }
  connect();
})();
