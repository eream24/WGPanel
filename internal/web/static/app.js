/* WGPanel — vanilla JS, no dependencies */
(function () {
  "use strict";

  // ---- theme: applied before first paint (script is loaded from <head>) ----
  // Default follows the OS via prefers-color-scheme; an explicit choice made
  // with the toggle button is stored in localStorage and always wins. While no
  // explicit choice is stored, the panel keeps live-following OS changes.
  (function () {
    var stored = null;
    try { stored = localStorage.getItem("wgpanel-theme"); } catch (e) {}
    var mql = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
    function apply(dark) { document.documentElement.classList.toggle("dark", !!dark); }
    if (stored === "dark") apply(true);
    else if (stored === "light") apply(false);
    else apply(mql ? mql.matches : false);
    if (!stored && mql) {
      var onChange = function (e) { apply(e.matches); };
      if (mql.addEventListener) mql.addEventListener("change", onChange);
      else if (mql.addListener) mql.addListener(onChange);
    }
  })();

  function init() {

    // ---- theme toggle ----
    var themeBtn = document.getElementById("theme-toggle");
    if (themeBtn) {
      themeBtn.addEventListener("click", function () {
        var dark = document.documentElement.classList.toggle("dark");
        try { localStorage.setItem("wgpanel-theme", dark ? "dark" : "light"); } catch (e) {}
      });
    }

    // ---- formatters ----
    function fmtBytes(n) {
      if (n == null || n < 0) return "?";
      if (n < 1024) return n + " B";
      var units = ["KB", "MB", "GB", "TB", "PB"];
      var f = n, i = -1;
      while (f >= 1024 && i < units.length - 1) { f /= 1024; i++; }
      return (f >= 100 ? f.toFixed(0) : f.toFixed(1)) + " " + units[i];
    }
    function fmtSpeed(n) { return n > 0 ? fmtBytes(n) + "/s" : "0 B/s"; }
    // Handshake ages are computed in SERVER time: the browser clock can be
    // minutes off (VM drift, wrong clock), which used to render a 20-second
    // handshake as "9m ago" while the server-side green dot was correct.
    // The page embeds data-server-now and every /api/stats response carries
    // "now", so the offset is learned from the server and re-applied —
    // silently, without nagging the user about their device clock.
    var serverOffset = 0;
    function nowSec() { return Math.floor(Date.now() / 1000) + serverOffset; }
    function fmtAge(d) {
      if (d < 5) return "just now";
      if (d < 60) return d + "s ago";
      if (d < 3600) return Math.floor(d / 60) + "m ago";
      if (d < 86400) return Math.floor(d / 3600) + "h ago";
      return Math.floor(d / 86400) + "d ago";
    }
    function ago(ts) {
      if (!ts) return "never";
      return fmtAge(nowSec() - ts);
    }
    function syncServerNow(sec) {
      if (!sec || !isFinite(sec)) return;
      var prev = serverOffset;
      serverOffset = sec - Math.floor(Date.now() / 1000);
      if (Math.abs(serverOffset - prev) >= 1) refreshAges();
    }

    // ---- AWG parameter wizard: fill the interface form with random values
    // that satisfy every documented AmneziaWG constraint. The SAME
    // constraints are enforced again server-side on save. Ranges follow the
    // AmneziaWG 3.1 installer "default" preset:
    //   Jc 3-6, Jmin 40-89, Jmax Jmin+50..250, S1/S2 15-150 (S2 != S1+56),
    //   S3 8-55, S4 4-27 except 16, H1..H4 pairwise distinct.
    // When the form has a HeaderProtectionKey field (AWG 3.x), the wizard
    // also generates a 32-byte base64 key and switches H1..H4 to the 3.1
    // profile (1..4) plus ContentPaddingAddition 32-128.
    var awgBtn = document.getElementById("awg-random");
    if (awgBtn) {
      awgBtn.addEventListener("click", function () {
        // the button sits in the 2.0 fieldset but the AWG 3.x fields live in
        // the neighbouring one — search the whole form
        var card = awgBtn.closest("form");
        if (!card) return;
        function randInt(lo, hi) { return lo + Math.floor(Math.random() * (hi - lo + 1)); }
        function set(name, v) {
          var el = card.querySelector('input[name="' + name + '"]');
          if (el) el.value = String(v);
        }
        var jc = randInt(3, 6);
        var jmin = randInt(40, 89);
        var jmax = Math.min(1280, jmin + randInt(50, 250));
        var s1 = randInt(15, 150);
        var s2 = randInt(15, 150);
        if (s2 === s1 + 56) s2 = (s2 % 149) + 15;
        var s3 = randInt(12, 55);
        var s4 = randInt(12, 27);
        if (s4 === 16) s4 = 17;
        set("jc", jc);
        set("jmin", jmin);
        set("jmax", jmax);
        set("s1", s1);
        set("s2", s2);
        set("s3", s3);
        set("s4", s4);
        // AWG 3.x extras (only exist on the interface form)
        var hpkField = card.querySelector('input[name="hpk"]');
        if (hpkField) {
          var bytes = new Uint8Array(32);
          if (window.crypto && crypto.getRandomValues) {
            crypto.getRandomValues(bytes);
          } else {
            for (var i = 0; i < 32; i++) bytes[i] = Math.floor(Math.random() * 256);
          }
          var b64 = btoa(String.fromCharCode.apply(null, bytes));
          hpkField.value = b64;
          set("cpad", "32-128");
          // with header protection the message type is hidden by the key:
          // the 3.1 profile pins H1..H4 to 1..4
          set("h1", 1); set("h2", 2); set("h3", 3); set("h4", 4);
        } else {
          var headers = [];
          while (headers.length < 4) {
            var h = randInt(5, 2147483647);
            if (headers.indexOf(h) < 0) headers.push(h);
          }
          set("h1", headers[0]);
          set("h2", headers[1]);
          set("h3", headers[2]);
          set("h4", headers[3]);
        }
        awgBtn.textContent = "Generated — review and save";
        setTimeout(function () { awgBtn.textContent = "Generate random valid values"; }, 2500);
      });
    }

    // ---- confirm dialogs on dangerous forms ----
    document.addEventListener("submit", function (e) {
      var f = e.target;
      if (f.classList && f.classList.contains("confirm")) {
        if (!window.confirm("This action cannot be undone. Continue?")) {
          e.preventDefault();
        }
      }
    });

    // ---- add-user dialog: Close / Cancel button, backdrop, outside click and Escape all close it ----
    function closeDropdown(d, returnFocus) {
      d.removeAttribute("open");
      if (returnFocus) {
        var s = d.querySelector("summary");
        if (s) s.focus();
      }
    }
    document.addEventListener("click", function (e) {
      var open = document.querySelector("details.dropdown[open]");
      if (!open) return;
      var btn = e.target.closest ? e.target.closest(".pop-close") : null;
      if (btn && open.contains(btn)) {
        closeDropdown(open, true);
        return;
      }
      // a click on the <details> element itself is the dimmed backdrop (its ::before)
      if (!open.contains(e.target) || e.target === open) closeDropdown(open, false);
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") {
        document.querySelectorAll("details.dropdown[open]").forEach(function (d) {
          closeDropdown(d, true);
        });
      }
    });
    // while the full-screen dialog is open the page behind it must not scroll;
    // on mouse devices put the cursor in the first field (not on touch: it pops the keyboard)
    var modalMql = window.matchMedia("(max-width: 960px)");
    function syncModalState(d) {
      var modal = modalMql.matches;
      document.documentElement.classList.toggle("modal-open", d.open && modal);
      var pop = d.querySelector(".pop");
      if (pop) pop.setAttribute("aria-modal", modal ? "true" : "false"); // a popover on desktop is not modal
      if (d.open && !window.matchMedia("(pointer: coarse)").matches) {
        var f = d.querySelector("input[name=name]");
        if (f) f.focus();
      }
    }
    document.addEventListener("toggle", function (e) {
      var d = e.target;
      if (!d.matches || !d.matches("details.dropdown")) return;
      syncModalState(d);
    }, true);
    // a window resized ACROSS the 960px line while the dialog is open must
    // update the scroll lock (narrow→wide would otherwise leave html.modal-open
    // set forever and the page behind the popover could never scroll again)
    if (modalMql.addEventListener) {
      modalMql.addEventListener("change", function () {
        var open = document.querySelector("details.dropdown[open]");
        if (open) syncModalState(open);
        else document.documentElement.classList.remove("modal-open");
      });
    } else if (modalMql.addListener) {
      modalMql.addListener(function () {
        var open = document.querySelector("details.dropdown[open]");
        if (open) syncModalState(open);
        else document.documentElement.classList.remove("modal-open");
      });
    }

    // ---- copy client config ----
    var copyBtn = document.getElementById("copy-config");
    if (copyBtn) {
      copyBtn.addEventListener("click", function () {
        var pre = document.getElementById("conf");
        if (!pre) return;
        var text = pre.textContent;
        function done() {
          copyBtn.textContent = "Copied";
          setTimeout(function () { copyBtn.textContent = "Copy"; }, 1500);
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done);
        } else {
          var ta = document.createElement("textarea");
          ta.value = text;
          document.body.appendChild(ta);
          ta.select();
          try { document.execCommand("copy"); } catch (err) {}
          document.body.removeChild(ta);
          done();
        }
      });
    }

    // ---- live filter ----
    var search = document.getElementById("search");
    if (search) {
      search.addEventListener("input", function () {
        var q = search.value.toLowerCase();
        document.querySelectorAll("#peer-rows tr.peer").forEach(function (tr) {
          tr.style.display = tr.textContent.toLowerCase().indexOf(q) >= 0 ? "" : "none";
        });
      });
    }

    // ---- relative handshake ages ----
    function refreshAges() {
      document.querySelectorAll("[data-cell='handshake'][data-ts]").forEach(function (el) {
        var ts = parseInt(el.getAttribute("data-ts"), 10) || 0;
        el.textContent = ts > 0 ? ago(ts) : "never";
      });
    }
    refreshAges();
    var rowsNow = document.getElementById("peer-rows");
    if (rowsNow) {
      var sn = parseInt(rowsNow.getAttribute("data-server-now"), 10);
      if (sn > 0) syncServerNow(sn);
    }

    // ---- live stats polling (dashboard) ----
    var rows = document.getElementById("peer-rows");
    if (rows) {
      var INTERVAL = 5000;
      setInterval(function () {
        fetch("/api/stats", { credentials: "same-origin" })
          .then(function (r) {
            if (r.status === 401) { window.location.href = "/login"; throw new Error("unauthorized"); }
            return r.json();
          })
          .then(update)
          .catch(function () { /* transient errors are ignored */ });
      }, INTERVAL);
    }

    function update(data) {
      if (data && data.now) syncServerNow(data.now);
      var ifcId = currentInterfaceId();
      var ifc = null;
      (data.interfaces || []).forEach(function (i) { if (i.id === ifcId) ifc = i; });
      if (!ifc) return;

      // header stat
      var statOnline = document.getElementById("stat-online");
      if (statOnline) statOnline.textContent = ifc.online;

      var byId = {};
      ifc.peers.forEach(function (p) { byId[p.id] = p; });

      document.querySelectorAll("#peer-rows tr.peer").forEach(function (tr) {
        var id = parseInt(tr.getAttribute("data-peer"), 10);
        var p = byId[id];
        if (!p) return;

        var dot = tr.querySelector("[data-cell='dot']");
        // online (fresh handshake) = green; enabled but no fresh handshake
        // = gray "offline" (never or stale — no persistent amber dot);
        // disabled = red.
        var cls = p.online ? "online" : (p.enabled ? "offline" : "disabled");
        if (dot) dot.className = "dot " + cls;

        var sp = tr.querySelector("[data-cell='speed']");
        if (sp) sp.innerHTML = "↓ " + fmtSpeed(p.speed_tx) + "<br>↑ " + fmtSpeed(p.speed_rx);

        var tt = tr.querySelector("[data-cell='totals']");
        if (tt) tt.innerHTML = "↓ " + fmtBytes(p.tx_total) + "<br>↑ " + fmtBytes(p.rx_total);

        var mo = tr.querySelector("[data-cell='month']");
        if (mo) {
          var html = fmtBytes(p.month_used);
          if (p.quota_bytes > 0) {
            html += ' <span class="muted">/ ' + fmtBytes(p.quota_bytes) + "</span>";
            var pct = p.month_used / p.quota_bytes * 100;
            if (pct > 100) pct = 100;
            var w = Math.round(pct);
            var cls2 = w >= 100 ? " over" : (w >= 90 ? " warn" : "");
            // SVG width attribute — CSP-safe (style attributes are blocked)
            html += '<svg class="qbar' + cls2 + '" viewBox="0 0 100 4" preserveAspectRatio="none" role="presentation"><rect x="0" y="0" width="' + w + '" height="4"></rect></svg>';
          }
          mo.innerHTML = html;
        }

        var hs = tr.querySelector("[data-cell='handshake']");
        if (hs) {
          hs.setAttribute("data-ts", p.last_handshake);
          if (p.age_seconds > 0) {
            // server-computed age: immune to a wrong browser clock
            hs.textContent = fmtAge(p.age_seconds);
          } else {
            hs.textContent = p.last_handshake > 0 ? ago(p.last_handshake) : "never";
          }
        }
      });
    }

    function currentInterfaceId() {
      var m = window.location.search.match(/[?&]ifc=(\d+)/);
      if (m) return parseInt(m[1], 10);
      var tabs = document.querySelectorAll(".tab");
      if (tabs.length === 1) {
        var href = tabs[0].getAttribute("href") || "";
        var mm = href.match(/ifc=(\d+)/);
        if (mm) return parseInt(mm[1], 10);
      }
      return -1;
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
