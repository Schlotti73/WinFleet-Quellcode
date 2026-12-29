// Stände durchsuchen wie im Explorer (pc_snapshot.html): Ein Klick auf einen
// Ordner tauscht nur Kopf, Baum und Liste, der Baum behält, was aufgeklappt
// ist, und Zurück im Browser geht einen Ordner zurück. Unterordner lädt der
// Baum beim Aufklappen nach. Das HTML kommt fertig vom Server
// (html/template); ohne JavaScript sind es normale Links.
(function () {
  "use strict";
  if (!window.fetch || !window.DOMParser || !document.getElementById("explorer")) return;
  var maxPick = 50, request = 0;
  var root = function () { return document.getElementById("explorer"); };
  var narrow = window.matchMedia && window.matchMedia("(max-width: 900px)").matches;
  if (narrow) document.getElementById("baum").open = false;

  // rows liefert die Ordner im Baum nach Pfad.
  function rows(el) {
    var out = {}, list = el.querySelectorAll("li[data-path]");
    for (var i = 0; i < list.length; i++) out[list[i].getAttribute("data-path")] = list[i];
    return out;
  }
  function kids(li) {
    for (var c = li.firstElementChild; c; c = c.nextElementSibling) if (c.tagName === "UL") return c;
    return null;
  }

  // keepOpen übernimmt aufgeklappte Ordner in den neuen Baum desselben
  // Stands.
  function keepOpen(from, to) {
    var a = rows(from), b = rows(to);
    Object.keys(a).forEach(function (path) {
      var ul = kids(a[path]), li = b[path];
      if (!ul || !li || !to.contains(li) || kids(li)) return;
      var cur = ul.querySelector("[aria-current]");
      if (cur) cur.removeAttribute("aria-current");
      li.appendChild(ul);
      var t = li.querySelector(".twist"), old = a[path].querySelector(".twist");
      if (t && old) t.setAttribute("aria-expanded", old.getAttribute("aria-expanded"));
    });
  }

  function show(doc, focus) {
    var now = root(), next = doc.getElementById("explorer");
    var tree = document.getElementById("baum"), fresh = document.importNode(doc.getElementById("baum"), true);
    var top = tree.querySelector(".treewrap").scrollTop;
    if (now.getAttribute("data-base") === next.getAttribute("data-base")) keepOpen(tree, fresh);
    fresh.open = tree.open;
    tree.replaceWith(fresh);
    ["kopf", "ordner"].forEach(function (id) {
      document.getElementById(id).replaceWith(document.importNode(doc.getElementById(id), true));
    });
    now.setAttribute("data-base", next.getAttribute("data-base"));
    document.title = doc.title;
    // Der gewählte Ordner bleibt im Baum sichtbar, ohne dass er springt.
    var wrap = fresh.querySelector(".treewrap"), cur = fresh.querySelector("[aria-current]");
    wrap.scrollTop = top;
    if (cur) {
      var c = cur.getBoundingClientRect(), w = wrap.getBoundingClientRect();
      if (c.top < w.top || c.bottom > w.bottom) wrap.scrollTop += c.top - w.top - w.height / 3;
    }
    var target = focus === "baum" && cur ? cur : document.getElementById("on");
    if (focus && target) target.focus({ preventScroll: true });
    count();
  }

  function load(url, push, focus) {
    var mine = ++request;
    root().setAttribute("aria-busy", "true");
    fetch(url, { credentials: "same-origin" }).then(function (r) {
      if (!r.ok || r.redirected && new URL(r.url).pathname.indexOf("/stand/") < 0) throw new Error("Seite");
      return r.text().then(function (html) { return { html: html, url: r.url }; });
    }).then(function (r) {
      if (mine !== request) return;
      var doc = new DOMParser().parseFromString(r.html, "text/html");
      if (!doc.getElementById("explorer")) throw new Error("Seite");
      if (push) history.pushState(null, "", r.url);
      show(doc, focus);
      root().removeAttribute("aria-busy");
    }).catch(function () {
      // Fehlerseite, Anmeldung oder keine Verbindung: der Browser zeigt es.
      if (mine === request) location.href = url;
    });
  }

  function toggle(a) {
    var li = a.closest("li"), ul = kids(li), open = a.getAttribute("aria-expanded") === "true";
    if (ul) {
      ul.hidden = open;
      a.setAttribute("aria-expanded", open ? "false" : "true");
      return;
    }
    fetch(a.getAttribute("data-more"), { credentials: "same-origin" }).then(function (r) {
      if (!r.ok || r.redirected) throw new Error("Baum");
      return r.text();
    }).then(function (html) {
      if (kids(li)) return;
      var got = new DOMParser().parseFromString(html, "text/html").querySelector("ul");
      li.appendChild(document.importNode(got, true));
      a.setAttribute("aria-expanded", "true");
    }).catch(function () { location.href = a.href; });
  }

  document.addEventListener("click", function (e) {
    if (e.defaultPrevented || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey || !e.target.closest) return;
    var a = e.target.closest("#explorer a");
    if (!a) return;
    if (a.classList.contains("twist")) {
      // Ohne Index gibt es nichts nachzuladen; dann öffnet der Link.
      if (!a.getAttribute("data-more") && !kids(a.closest("li"))) return;
      e.preventDefault();
      toggle(a);
    } else if (a.hasAttribute("data-nav")) {
      e.preventDefault();
      load(a.href, true, a.closest("#baum") ? "baum" : a.closest("#ordner") ? "ordner" : "");
    }
  });
  window.addEventListener("popstate", function () { load(location.href, false, ""); });

  // Markierte zählen; die Knöpfe darüber gelten nur mit Auswahl.
  function count() {
    var form = document.querySelector("#ordner form");
    if (!form) return;
    var n = form.querySelectorAll('tbody input[name="pfad"]:checked').length;
    var btns = form.querySelectorAll("[data-pick]");
    for (var i = 0; i < btns.length; i++) btns[i].disabled = n === 0 || n > maxPick;
    form.querySelector("[data-picked]").textContent = n === 0 ? "Nichts markiert" : n + " markiert" + (n > maxPick ? ", höchstens " + maxPick + " auf einmal" : "");
  }
  document.addEventListener("change", function (e) { if (e.target.closest && e.target.closest("#ordner")) count(); });
  window.addEventListener("pageshow", count);
  count();
})();
