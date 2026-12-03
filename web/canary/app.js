// Forelock canary dashboard. Plain JavaScript, no dependencies, no network
// access except fetching feed.json from the same origin. All feed text is
// inserted with textContent, never as HTML.
(function () {
  "use strict";

  var STALE_DAYS = 120;
  var LEVEL_TEXT = {
    GREEN: "No signal currently reports evidence that RSA or elliptic-curve cryptography has been broken.",
    WATCH: "Several signals are developing. Plan your migration; nothing is broken yet.",
    ALERT: "A signal reports credible evidence that a deployed scheme is weakening. Read the signal and its sources.",
    UNREVIEWED: "Draft. No maintainer has confirmed these signals against their sources yet, so this is not an assessment of whether RSA or elliptic-curve cryptography is safe."
  };
  var STATUS_ORDER = { alert: 0, watch: 1, green: 2 };

  var $ = function (id) { return document.getElementById(id); };

  // Mirrors pkg/canary.Aggregate: any alert (or unknown status) gives ALERT,
  // otherwise two or more watch give WATCH, otherwise any unreviewed signal
  // gives UNREVIEWED, otherwise GREEN.
  function aggregate(signals) {
    var watch = 0;
    for (var i = 0; i < signals.length; i++) {
      var s = signals[i].status;
      if (s === "watch") { watch++; }
      else if (s !== "green") { return "ALERT"; }
    }
    if (watch >= 2) { return "WATCH"; }
    for (var j = 0; j < signals.length; j++) {
      if (signals[j].needs_review || !signals[j].last_reviewed) { return "UNREVIEWED"; }
    }
    return "GREEN";
  }

  function el(tag, className, text) {
    var e = document.createElement(tag);
    if (className) { e.className = className; }
    if (text !== undefined) { e.textContent = text; }
    return e;
  }

  function safeUrl(u) {
    return typeof u === "string" && /^https?:\/\//i.test(u) && !/\s/.test(u);
  }

  function daysBetween(a, b) {
    return (b - a) / 86400000;
  }

  function showProblem(msg) {
    var p = $("problem");
    p.textContent = msg;
    p.hidden = false;
  }

  function setLevel(level, text, meta) {
    var box = $("status");
    box.className = "level level-" + level.toLowerCase().replace(" ", "-");
    $("level-word").textContent = level;
    $("level-text").textContent = text;
    $("level-meta").textContent = meta || "";
  }

  function renderSignal(sg, generated) {
    var li = el("li", "signal s-" + (STATUS_ORDER[sg.status] === undefined ? "alert" : sg.status));
    var tags = el("div", "tags");
    tags.appendChild(el("span", "tag status " + sg.status, sg.status));
    tags.appendChild(el("span", "tag", sg.category));
    if (sg.needs_review) {
      tags.appendChild(el("span", "tag warn", "needs maintainer review"));
    }
    var neverReviewed = !sg.last_reviewed;
    var reviewed = new Date(sg.last_reviewed + "T00:00:00Z");
    if (neverReviewed) {
      tags.appendChild(el("span", "tag warn", "not yet reviewed by a maintainer"));
    } else if (isNaN(reviewed) || daysBetween(reviewed, generated) > STALE_DAYS) {
      tags.appendChild(el("span", "tag warn", "stale: not reviewed for over " + STALE_DAYS + " days"));
    }
    li.appendChild(tags);
    li.appendChild(el("h3", null, sg.title));
    li.appendChild(el("p", null, sg.summary));
    li.appendChild(el("p", "reviewed", (neverReviewed ? "Draft: no maintainer has reviewed this signal yet." : "Last reviewed " + sg.last_reviewed + ".") + " Curated by project maintainers, verify at source."));
    var ul = el("ul", "sources");
    (sg.sources || []).forEach(function (u) {
      var item = el("li");
      if (safeUrl(u)) {
        var a = el("a", null, u);
        a.href = u;
        a.rel = "noopener noreferrer";
        item.appendChild(a);
      } else {
        item.textContent = "(invalid source URL omitted)";
      }
      ul.appendChild(item);
    });
    li.appendChild(ul);
    return li;
  }

  function render(feed) {
    if (!feed || feed.format !== "forelock-canary-feed" || feed.version !== 1 || !Array.isArray(feed.signals)) {
      throw new Error("feed.json is not a Forelock canary feed (format or version not recognized).");
    }
    var generated = new Date(feed.generated_at);
    if (isNaN(generated)) { throw new Error("feed.json has no valid generated_at."); }

    var level = feed.level;
    if (!LEVEL_TEXT[level]) { throw new Error("feed.json has an unknown level."); }
    var computed = aggregate(feed.signals);
    if (computed !== level) {
      showProblem("The level in this feed (" + level + ") does not match its signals (" + computed + "). Do not trust this feed; verify it with the command line tool.");
      level = "ALERT";
    }
    var unreviewed = feed.signals.filter(function (sg) { return sg.needs_review || !sg.last_reviewed; }).length;
    var draftNote = unreviewed && level !== "UNREVIEWED" ? " " + unreviewed + " of " + feed.signals.length + " signals are unreviewed drafts, so treat this level as provisional." : (unreviewed ? " " + unreviewed + " of " + feed.signals.length + " signals are unreviewed drafts." : "");
    setLevel(level, LEVEL_TEXT[level], "Feed generated " + generated.toISOString().replace(".000Z", "Z") + ". " + feed.signals.length + " signals." + draftNote);

    var list = $("signals");
    list.textContent = "";
    feed.signals.slice().sort(function (a, b) {
      var oa = STATUS_ORDER[a.status], ob = STATUS_ORDER[b.status];
      return (oa === undefined ? -1 : oa) - (ob === undefined ? -1 : ob);
    }).forEach(function (sg) { list.appendChild(renderSignal(sg, generated)); });

    var key = feed.signing_key || {};
    $("fingerprint").textContent = key.fingerprint || "unknown";
    $("generated").textContent = generated.toISOString().replace(".000Z", "Z");
    if (feed.notice) {
      var n = $("problem");
      if (n.hidden) {
        // The curation notice travels with the signed feed.
        $("rules").textContent = "Rules: any alert gives ALERT; otherwise two or more watch give WATCH; otherwise any unreviewed signal gives UNREVIEWED; otherwise GREEN. " + feed.notice;
      }
    }
  }

  function setupCopy() {
    var btn = $("copy");
    if (!navigator.clipboard || !navigator.clipboard.writeText) { return; }
    btn.hidden = false;
    btn.addEventListener("click", function () {
      navigator.clipboard.writeText($("snippet").textContent).then(function () {
        btn.textContent = "Copied";
        setTimeout(function () { btn.textContent = "Copy"; }, 1500);
      }, function () { btn.textContent = "Copy failed"; });
    });
  }

  function load() {
    setupCopy();
    fetch("feed.json", { cache: "no-store" })
      .then(function (r) {
        if (!r.ok) { throw new Error("feed.json could not be loaded (HTTP " + r.status + ")."); }
        return r.json();
      })
      .then(render)
      .catch(function (err) {
        var offline = location.protocol === "file:";
        // Unavailable is neither green nor an alert: say so plainly.
        setLevel("NO DATA", "The feed could not be shown. Treat the canary as unavailable, not as green.", "");
        $("status").className = "level level-loading";
        showProblem(err.message + (offline ? " Browsers block loading feed.json from a file: URL; serve this folder instead, for example: python3 -m http.server -d web/canary" : ""));
      });
  }

  load();
})();
