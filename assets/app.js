/* عدة ياسين — language toggle + shelf filter. No dependencies, no network. */
(function () {
  var root = document.documentElement;
  var STORE = "kit-lang";
  var originals = new Map();

  function remember(el) {
    if (!originals.has(el)) originals.set(el, el.textContent);
  }

  document.querySelectorAll("[data-en]").forEach(function (el) {
    remember(el);
    if (el.dataset.enPh !== undefined) return;
    el.dataset.ar = el.textContent;
  });

  function apply(lang) {
    var en = lang === "en";
    root.lang = en ? "en" : "ar";
    root.dir = en ? "ltr" : "rtl";

    document.querySelectorAll("[data-en]").forEach(function (el) {
      remember(el);
      var text = en ? el.dataset.en : originals.get(el);
      el.textContent = text;
      if (el.dataset.text !== undefined) el.dataset.text = text;
    });

    document.querySelectorAll("[data-en-ph]").forEach(function (el) {
      if (el.dataset.arPh === undefined) el.dataset.arPh = el.getAttribute("placeholder") || "";
      el.setAttribute("placeholder", en ? el.dataset.enPh : el.dataset.arPh);
    });

    document.querySelectorAll("[data-en-aria]").forEach(function (el) {
      if (el.dataset.arAria === undefined) el.dataset.arAria = el.getAttribute("aria-label") || "";
      el.setAttribute("aria-label", en ? el.dataset.enAria : el.dataset.arAria);
    });

    document.querySelectorAll("[data-en-alt]").forEach(function (el) {
      if (el.dataset.arAlt === undefined) el.dataset.arAlt = el.getAttribute("alt") || "";
      el.setAttribute("alt", en ? el.dataset.enAlt : el.dataset.arAlt);
    });

    document.querySelectorAll("[data-en-title]").forEach(function (el) {
      if (el.dataset.arTitle === undefined) el.dataset.arTitle = el.getAttribute("title") || "";
      el.setAttribute("title", en ? el.dataset.enTitle : el.dataset.arTitle);
    });

    document.querySelectorAll(".lang span").forEach(function (s) {
      var on = s.dataset.lang === (en ? "en" : "ar");
      s.classList.toggle("on", on);
      s.setAttribute("aria-current", on ? "true" : "false");
    });

    try { localStorage.setItem(STORE, en ? "en" : "ar"); } catch (e) {}
  }

  var saved = null;
  try { saved = localStorage.getItem(STORE); } catch (e) {}
  apply(saved === "en" ? "en" : "ar");

  var toggle = document.querySelector(".lang");
  if (toggle) {
    toggle.addEventListener("click", function (ev) {
      var picked = ev.target.closest("[data-lang]");
      var lang = picked ? picked.dataset.lang : (root.lang === "en" ? "ar" : "en");
      apply(lang);
    });
  }

  /* shelf filter */
  var chips = Array.prototype.slice.call(document.querySelectorAll(".chip[data-filter]"));
  var cards = Array.prototype.slice.call(document.querySelectorAll(".card[data-platform]"));
  var search = document.getElementById("q");
  var grid = document.getElementById("shelf");
  var slot = document.querySelector(".card-empty");
  var emptyMsg = document.getElementById("noresults");
  var active = "all";

  function matches(card, term) {
    var byPlatform = active === "all" || card.dataset.platform.split(" ").indexOf(active) !== -1;
    if (!byPlatform) return false;
    if (!term) return true;
    var hay = (card.dataset.search || "") + " " + (card.textContent || "");
    return hay.toLowerCase().indexOf(term) !== -1;
  }

  function render() {
    var term = (search && search.value ? search.value : "").trim().toLowerCase();
    var shown = 0;
    cards.forEach(function (card) {
      var ok = matches(card, term);
      card.hidden = !ok;
      if (ok) shown++;
    });
    if (slot) slot.hidden = !!(term || active !== "all");
    if (emptyMsg) emptyMsg.hidden = shown !== 0;
  }

  chips.forEach(function (chip) {
    chip.addEventListener("click", function () {
      active = chip.dataset.filter;
      chips.forEach(function (c) { c.setAttribute("aria-pressed", c === chip ? "true" : "false"); });
      render();
    });
  });

  if (search) search.addEventListener("input", render);
  /* camcorder timecode: counts from page load, one tick a second */
  var tc = document.getElementById("tc");
  if (tc) {
    var t0 = Date.now();
    setInterval(function () {
      var s = Math.floor((Date.now() - t0) / 1000);
      var pad = function (n) { return (n < 10 ? "0" : "") + n; };
      tc.textContent = pad(Math.floor(s / 3600)) + ":" + pad(Math.floor(s / 60) % 60) + ":" + pad(s % 60);
    }, 1000);
  }
})();

/* deck: clock, transport, favourite, tape pause. Same rules: no deps, no network. */
(function () {
  var root = document.documentElement;
  var d = document.getElementById("deckdate");
  var h = document.getElementById("deckhour");
  var hh = document.getElementById("dialh");
  var mm = document.getElementById("dialm");
  var MONTHS = ["JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"];

  function tick() {
    var now = new Date();
    var pad = function (n) { return (n < 10 ? "0" : "") + n; };
    if (d) d.textContent = pad(now.getMonth() + 1) + "/" + pad(now.getDate());
    if (h) {
      var hr = now.getHours() % 12 || 12;
      h.textContent = hr + " " + (now.getHours() < 12 ? "AM" : "PM");
    }
    if (hh) hh.style.transform = "rotate(" + ((now.getHours() % 12) * 30 + now.getMinutes() * 0.5) + "deg)";
    if (mm) mm.style.transform = "rotate(" + (now.getMinutes() * 6) + "deg)";
    var dt = document.querySelector(".osd .dt");
    if (dt) dt.textContent = MONTHS[now.getMonth()] + "." + pad(now.getDate()) + "." + now.getFullYear();
  }
  tick();
  setInterval(tick, 10000);

  /* transport: prev / next stop through the page */
  var stops = [".hero", "#shelf", ".deckwrap", "#add"]
    .map(function (sel) { return document.querySelector(sel); })
    .filter(Boolean);
  var reduced = window.matchMedia("(prefers-reduced-motion: reduce)");

  function go(dir) {
    var y = window.scrollY || window.pageYOffset;
    var target = null;
    stops.forEach(function (el) {
      var top = el.getBoundingClientRect().top + y - 70;
      if (dir > 0 && top > y + 12 && target === null) target = top;
      if (dir < 0 && top < y - 12) target = top;
    });
    if (target === null) target = dir > 0 ? document.body.scrollHeight : 0;
    window.scrollTo({ top: target, behavior: reduced.matches ? "auto" : "smooth" });
  }

  Array.prototype.forEach.call(document.querySelectorAll(".deck__tbtn[data-step]"), function (b) {
    b.addEventListener("click", function () { go(parseInt(b.dataset.step, 10)); });
  });

  /* tape transport: pause the atmosphere layers */
  var pause = document.getElementById("tapepause");
  if (pause) {
    var setPause = function (paused) {
      root.classList.toggle("tape-paused", paused);
      pause.setAttribute("aria-pressed", paused ? "true" : "false");
      pause.dataset.arAria = paused ? "شغّل الحركة" : "وقّف الحركة";
      pause.dataset.enAria = paused ? "Resume motion" : "Pause motion";
      pause.setAttribute("aria-label", root.lang === "en" ? pause.dataset.enAria : pause.dataset.arAria);
      pause.setAttribute("title", pause.getAttribute("aria-label"));
    };
    setPause(root.classList.contains("tape-paused"));
    pause.addEventListener("click", function () {
      setPause(!root.classList.contains("tape-paused"));
    });
  }

  /* favourite the reel */
  var heart = document.querySelector(".deck__heart");
  if (heart) {
    var KEY = "reel-fav";
    var saved = null;
    try { saved = localStorage.getItem(KEY); } catch (e) {}
    var setFav = function (on) {
      heart.setAttribute("aria-pressed", on ? "true" : "false");
      try { localStorage.setItem(KEY, on ? "1" : "0"); } catch (e) {}
    };
    setFav(saved === "1");
    heart.addEventListener("click", function () {
      setFav(heart.getAttribute("aria-pressed") !== "true");
    });
  }
})();
