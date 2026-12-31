// Darstellung im Kopf, Hilfe-Panel, Kopieren von Befehlen (layout.html) und
// Häkchen „alle markieren“ im Kopf der PC-Tabellen.
// Schreibt die Cookies wf_theme und wf_help, die der Server beim Rendern
// liest (ui_prefs.go), damit die nächste Seite gleich passend erscheint.
// Setzt nur Attribute und Text, nie Styles oder HTML (CSP).
(function () {
  "use strict";
  var year = 60 * 60 * 24 * 365;

  function setCookie(name, value) {
    document.cookie = name + "=" + value + "; Path=/; SameSite=Strict; Secure; Max-Age=" + (value ? year : 0);
  }

  // Farbschema: System → Hell → Dunkel → System. „System“ folgt der
  // Einstellung des Betriebssystems (prefers-color-scheme in app.css).
  var theme = document.getElementById("theme-toggle");
  if (theme) {
    var order = ["", "light", "dark"], names = { "": "System", light: "Hell", dark: "Dunkel" };
    var mode = theme.getAttribute("data-current") || "";
    if (order.indexOf(mode) < 0) mode = "";
    var show = function () {
      var spans = theme.querySelectorAll("[data-mode]");
      for (var i = 0; i < spans.length; i++) spans[i].hidden = spans[i].getAttribute("data-mode") !== mode;
      var next = order[(order.indexOf(mode) + 1) % order.length];
      var label = "Darstellung: " + names[mode] + ". Wechseln zu " + names[next];
      theme.title = label;
      theme.setAttribute("aria-label", label);
    };
    show();
    theme.hidden = false;
    theme.addEventListener("click", function () {
      mode = order[(order.indexOf(mode) + 1) % order.length];
      if (mode) document.documentElement.setAttribute("data-theme", mode);
      else document.documentElement.removeAttribute("data-theme");
      setCookie("wf_theme", mode);
      show();
    });
  }

  // Hilfe: offen oder zu, gilt für alle Seiten dieses Browsers. Der
  // ?-Knopf steht, wo im offenen Panel das X steht; offen ist er verborgen.
  var toggle = document.getElementById("help-toggle");
  var panel = document.getElementById("help-panel");
  var close = document.getElementById("help-close");
  if (toggle && panel) {
    var setOpen = function (open, focus) {
      panel.hidden = !open;
      toggle.hidden = open;
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      setCookie("wf_help", open ? "1" : "");
      if (focus) (open ? document.getElementById("help-title") : toggle).focus();
    };
    toggle.addEventListener("click", function () { setOpen(true, true); });
    if (close) close.addEventListener("click", function () { setOpen(false, true); });
    panel.addEventListener("keydown", function (e) {
      if (e.key === "Escape") setOpen(false, true);
    });
  }

  // Nach dem Absenden sperrt die Seite alle Knöpfe, die etwas ändern, bis
  // die Antwort da ist. Ein zweiter Klick bräche sonst die laufende Anfrage ab.
  // Länger laufende Aufträge sperrt der Server selbst (disabled im HTML).
  // Bewusst aria-disabled statt disabled: Firefox merkt sich disabled über das
  // Neuladen hinweg, und der Fokus bliebe nicht stehen.
  // Downloads (data-download) lassen die Seite stehen; dort gilt die Sperre
  // nur kurz. pending fragt refresh.js ab, damit es so lange nichts tauscht.
  var pending = false, unlockTimer = 0;
  window.wfPending = function () { return pending; };
  var lock = function (on) {
    var b = document.querySelectorAll('form[method="post"]:not(#logout-form) [type="submit"]');
    for (var i = 0; i < b.length; i++) {
      if (on) b[i].setAttribute("aria-disabled", "true");
      else b[i].removeAttribute("aria-disabled");
    }
    pending = on;
  };
  document.addEventListener("submit", function (e) {
    if (!pending || e.target.id === "logout-form") return;
    e.preventDefault();
    e.stopImmediatePropagation();
  }, true);
  document.addEventListener("submit", function (e) {
    var f = e.target, by = e.submitter;
    if (e.defaultPrevented || (f.getAttribute("method") || "").toLowerCase() !== "post" || f.id === "logout-form") return;
    var stays = f.hasAttribute("data-download") && !(by && by.hasAttribute("formaction"));
    lock(true);
    clearTimeout(unlockTimer);
    // 90 s: Der Server beendet jede Antwort nach 60 s. Danach kommt keine
    // mehr, etwa weil jemand das Laden angehalten hat.
    unlockTimer = setTimeout(function () { lock(false); }, stays ? 3000 : 90000);
  });
  // „Zurück“ im Browser zeigt die Seite so, wie sie verlassen wurde.
  window.addEventListener("pageshow", function (e) { if (e.persisted) lock(false); });

  // Kopieren: ein Knopf an jedem Befehl (pre.cmd), aus der Vorlage
  // tpl-copy. Kopiert wird der Text des Befehls; danach zeigt der Knopf
  // kurz einen Haken und copy-status meldet es Screenreadern.
  var tpl = document.getElementById("tpl-copy");
  var status = document.getElementById("copy-status");
  if (tpl && tpl.content && navigator.clipboard && window.isSecureContext) {
    var add = function () {
      var cmds = document.querySelectorAll("pre.cmd");
      for (var i = 0; i < cmds.length; i++) {
        if (cmds[i].querySelector(".copybtn")) continue;
        cmds[i].appendChild(document.importNode(tpl.content, true));
      }
    };
    add();
    // Nachgeladene Abschnitte (refresh.js) bekommen den Knopf auch.
    if (window.MutationObserver) new MutationObserver(add).observe(document.body, { childList: true, subtree: true });
    document.addEventListener("click", function (e) {
      var btn = e.target.closest ? e.target.closest(".copybtn") : null;
      if (!btn) return;
      var pre = btn.closest("pre.cmd");
      if (!pre) return;
      var text = "";
      for (var n = pre.firstChild; n; n = n.nextSibling) {
        if (n !== btn) text += n.textContent;
      }
      navigator.clipboard.writeText(text.replace(/\s+$/, "")).then(function () {
        btn.setAttribute("data-done", "");
        btn.title = "Kopiert";
        if (status) status.textContent = "Befehl kopiert";
        setTimeout(function () {
          btn.removeAttribute("data-done");
          btn.title = "Befehl kopieren";
          if (status) status.textContent = "";
        }, 2000);
      }, function () {
        btn.title = "Kopieren nicht möglich";
      });
    });
  }

  // Alle markieren: Das Häkchen im Tabellenkopf (data-select-all) setzt
  // die Häkchen name="id", "pfad" oder "update" derselben Tabelle. Sind nur manche markiert,
  // zeigt es einen Strich (indeterminate). Ohne JavaScript bleibt es
  // verborgen, weil es dann nichts tun könnte.
  var pcBoxes = function (table) {
    return table.querySelectorAll('tbody input[type="checkbox"][name="id"], tbody input[type="checkbox"][name="pfad"], tbody input[type="checkbox"][name="update"]');
  };
  var syncAll = function (table) {
    var all = table ? table.querySelector("input[data-select-all]") : null;
    if (!all) return;
    var boxes = pcBoxes(table), n = 0;
    for (var i = 0; i < boxes.length; i++) if (boxes[i].checked) n++;
    all.checked = boxes.length > 0 && n === boxes.length;
    all.indeterminate = n > 0 && n < boxes.length;
    all.disabled = boxes.length === 0;
  };
  var showAll = function () {
    var alls = document.querySelectorAll("input[data-select-all]");
    for (var i = 0; i < alls.length; i++) {
      if (!alls[i].hidden) continue;
      alls[i].hidden = false;
      syncAll(alls[i].closest("table"));
    }
  };
  showAll();
  // Nachgeladene Abschnitte (refresh.js) bringen ein neues, verborgenes
  // Häkchen mit; refresh.js tauscht nie, solange etwas markiert ist.
  if (window.MutationObserver) new MutationObserver(showAll).observe(document.body, { childList: true, subtree: true });
  // Zurück im Browser stellt markierte Häkchen wieder her.
  window.addEventListener("pageshow", function () {
    var alls = document.querySelectorAll("input[data-select-all]");
    for (var i = 0; i < alls.length; i++) syncAll(alls[i].closest("table"));
  });
  // Agent-Version verteilen: Die Wahl der Version markiert alle PCs mit
  // einem älteren Agent; für die erste Version tut das schon der Server.
  var older = function (a, b) {
    var x = a.split("."), y = b.split(".");
    for (var i = 0; i < 3; i++) {
      var n = parseInt(x[i], 10), m = parseInt(y[i], 10);
      if (isNaN(n)) return true; // ohne Version, etwa Entwicklungsstand
      if (n !== m) return n < m;
    }
    return false;
  };
  document.addEventListener("change", function (e) {
    var t = e.target;
    if (!t || !t.hasAttribute || !t.hasAttribute("data-mark-older") || !t.form) return;
    var boxes = t.form.querySelectorAll('input[name="id"][data-version]');
    for (var i = 0; i < boxes.length; i++) boxes[i].checked = older(boxes[i].getAttribute("data-version"), t.value);
    if (boxes.length) syncAll(boxes[0].closest("table"));
  });
  document.addEventListener("change", function (e) {
    var t = e.target;
    if (!t || t.type !== "checkbox" || !t.closest) return;
    var table = t.closest("table");
    if (!table) return;
    if (t.hasAttribute("data-select-all")) {
      var boxes = pcBoxes(table);
      for (var i = 0; i < boxes.length; i++) boxes[i].checked = t.checked;
      t.indeterminate = false;
    } else if (t.name === "id" || t.name === "pfad" || t.name === "update") {
      syncAll(table);
    }
  });
})();
