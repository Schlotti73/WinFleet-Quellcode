// Live-Ansicht auf der PC-Seite: liest Server-Sent Events und setzt die
// Texte ein. Nur textContent, nie innerHTML: Paketnamen und Meldungen kommen
// von den PCs und gelten als unzuverlässig.
(function () {
  "use strict";
  var box = document.getElementById("live");
  if (!box || !window.EventSource) return;
  var steps = document.getElementById("live-steps");
  var status = document.getElementById("live-status");
  var title = document.getElementById("live-title");
  var meta = document.getElementById("live-meta");
  var done = document.getElementById("live-done");
  var bars = document.getElementById("live-bars");
  var SVG = "http://www.w3.org/2000/svg";
  var wasActive = null;

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text) e.textContent = text;
    return e;
  }
  function badge(tone, text) { return el("span", "badge " + tone, text); }
  function clear(e) { while (e.firstChild) e.removeChild(e.firstChild); }

  // Balken als SVG mit Breiten als Attribute: Die CSP erlaubt keine
  // Inline-Styles.
  function rect(cls, x, w) {
    var r = document.createElementNS(SVG, "rect");
    r.setAttribute("class", cls);
    r.setAttribute("x", x);
    r.setAttribute("y", "0");
    r.setAttribute("width", w);
    r.setAttribute("height", "10");
    return r;
  }
  function renderBars(list) {
    if (!bars) return;
    clear(bars);
    (list || []).forEach(function (b) {
      var box = el("div", "livebar");
      var head = el("div");
      head.appendChild(el("span", "strong", b.title));
      head.appendChild(document.createTextNode(" "));
      head.appendChild(el("span", "muted small", b.text));
      box.appendChild(head);
      var wrap = el("div", "barwrap");
      var svg = document.createElementNS(SVG, "svg");
      svg.setAttribute("class", "bar");
      svg.setAttribute("viewBox", "0 0 100 10");
      svg.setAttribute("preserveAspectRatio", "none");
      svg.setAttribute("role", "img");
      svg.setAttribute("aria-label", b.title + ": " + b.text);
      svg.appendChild(rect("seg-wait", "0", "100"));
      (b.segs || []).forEach(function (s) { svg.appendChild(rect(s.class, s.x, s.w)); });
      wrap.appendChild(svg);
      box.appendChild(wrap);
      bars.appendChild(box);
    });
  }

  function countdowns() {
    var now = Date.now();
    var list = steps.querySelectorAll("[data-until]");
    for (var i = 0; i < list.length; i++) {
      var left = Math.max(0, Math.round((Date.parse(list[i].getAttribute("data-until")) - now) / 1000));
      list[i].textContent = left > 0 ? " · nächster Versuch in " + Math.floor(left / 60) + ":" + ("0" + (left % 60)).slice(-2) + " min" : " · nächster Versuch läuft";
    }
  }

  function render(v) {
    var pcState = document.getElementById("pc-state");
    if (pcState && v.state) { pcState.className = "badge " + v.tone; pcState.textContent = v.state; }
    clear(status);
    clear(meta);
    if (v.job) {
      title.textContent = v.job.label + " vom " + v.job.issued;
      status.appendChild(badge(v.job.tone, v.job.status_text));
      if (v.job.error) status.appendChild(el("span", "mono muted", " " + v.job.error));
      if (v.job.detail) status.appendChild(el("span", "small", " " + v.job.detail));
      meta.appendChild(document.createTextNode("von " + v.job.by + " · "));
    } else {
      title.textContent = "Kein Auftrag";
      status.appendChild(el("span", "muted", "Hier erscheint der Fortschritt, sobald ein Auftrag angefordert ist."));
    }
    meta.appendChild(el("span", "", "live · " + new Date().toLocaleTimeString("de-DE")));
    renderBars(v.bars);
    clear(steps);
    (v.steps || []).forEach(function (s) {
      var li = el("li");
      li.appendChild(badge(s.tone, s.state));
      var mid = el("span");
      mid.appendChild(el("span", "strong", s.title));
      if (s.detail) mid.appendChild(el("span", "muted", " " + s.detail));
      if (s.until) { var c = el("span", "muted"); c.setAttribute("data-until", s.until); mid.appendChild(c); }
      li.appendChild(mid);
      li.appendChild(el("span", "mono muted", s.time || ""));
      steps.appendChild(li);
    });
    countdowns();
    if (wasActive === true && !v.active) done.hidden = false;
    if (v.active) done.hidden = true;
    wasActive = v.active;
  }

  function connect() {
    var src = new EventSource(box.getAttribute("data-src"));
    src.onmessage = function (e) {
      try { render(JSON.parse(e.data)); } catch (err) { /* unvollständige Meldung: nächste abwarten */ }
    };
    src.onerror = function () {
      clear(meta);
      meta.appendChild(el("span", "", "Verbindung unterbrochen, verbinde neu …"));
      // Gibt der Browser auf (Fehlerantwort, Neustart des Servers), selbst weiter.
      if (src.readyState === EventSource.CLOSED) setTimeout(connect, 10000);
    };
  }
  connect();
  setInterval(countdowns, 1000);
})();
