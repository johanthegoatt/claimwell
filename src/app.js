// Claimwell page glue: read the box, run the engine in core.js, show the three
// parts split on their dots, pretty-print the header, read each claim back in
// plain words, list the flags, and (for HS256 only) check the signature against
// a secret you paste using the browser's own Web Crypto. All the decoding and the
// plain-words read live in core.js. The token and the secret never leave the page;
// the page is served with a Content-Security-Policy that blocks every network
// connection, so there is nowhere for them to go.
(function () {
  "use strict";
  var C = window.Claimwell;
  var $ = function (id) { return document.getElementById(id); };
  var box = $("token");
  var splitBox = $("split");
  var statusBox = $("status");
  var headerBox = $("header-json");
  var claimsBox = $("claims");
  var warnBox = $("warnings");
  var verifyWrap = $("verify");
  var secretBox = $("secret");
  var verifyOut = $("verify-out");

  function esc(s) {
    return String(s).replace(/[&<>]/g, function (c) {
      return ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c];
    });
  }

  var STATUS = {
    valid: { cls: "s-ok", text: "In date", mood: "happy", ctx: "ok" },
    expired: { cls: "s-warn", text: "Expired", mood: "worried", ctx: "warn" },
    notyet: { cls: "s-warn", text: "Not valid yet", mood: "worried", ctx: "warn" },
    nodates: { cls: "s-info", text: "No expiry set", mood: "calm", ctx: "warn" },
    encrypted: { cls: "s-info", text: "Encrypted (JWE)", mood: "calm", ctx: "ok" },
    undecodable: { cls: "s-bad", text: "Could not read it", mood: "puzzled", ctx: "bad" }
  };

  function renderSplit(seg, ok) {
    var h = seg.header, p = seg.payload, s = seg.signature;
    var parts = [];
    if (h) parts.push('<span class="seg seg-h" title="header">' + esc(h) + "</span>");
    if (p) parts.push('<span class="seg seg-p" title="payload">' + esc(p) + "</span>");
    if (s) parts.push('<span class="seg seg-s" title="signature">' + esc(s) + "</span>");
    var dot = '<span class="dotsep">.</span>';
    splitBox.innerHTML = parts.join(dot);
    splitBox.hidden = parts.length === 0;
  }

  function renderClaims(rows) {
    if (!rows.length) { claimsBox.innerHTML = ""; claimsBox.hidden = true; return; }
    var html = rows.map(function (r) {
      var val;
      if (r.isTime) {
        val = '<span class="when">' + esc(r.when) + '</span> <span class="rel">' + esc(r.rel) + "</span>";
      } else if (r.value && typeof r.value === "object") {
        val = "<code>" + esc(JSON.stringify(r.value)) + "</code>";
      } else {
        val = "<code>" + esc(String(r.value)) + "</code>";
      }
      var labelled = r.registered || r.common;
      var tag = labelled ? ' <span class="reg">' + esc(r.label) + "</span>" : "";
      var cls = r.registered ? "claim reg-claim" : (r.common ? "claim common-claim" : "claim");
      return '<li class="' + cls + '">' +
        '<span class="ckey">' + esc(r.key) + "</span>" + tag +
        '<span class="cval">' + val + "</span></li>";
    }).join("");
    claimsBox.innerHTML = html;
    claimsBox.hidden = false;
  }

  function renderWarnings(warnings) {
    if (!warnings.length) { warnBox.innerHTML = ""; warnBox.hidden = true; return; }
    var order = { high: 0, warn: 1, info: 2 };
    var sorted = warnings.slice().sort(function (a, b) { return order[a.level] - order[b.level]; });
    warnBox.innerHTML = sorted.map(function (w) {
      var label = w.level === "high" ? "Risk" : (w.level === "warn" ? "Heads up" : "Note");
      return '<li class="w w-' + w.level + '"><span class="wtag">' + label + "</span>" + esc(w.text) + "</li>";
    }).join("");
    warnBox.hidden = false;
  }

  function clearOut() {
    splitBox.hidden = true; statusBox.hidden = true;
    headerBox.hidden = true; claimsBox.hidden = true; warnBox.hidden = true;
    verifyWrap.hidden = true; verifyOut.textContent = ""; verifyOut.className = "verify-out";
  }

  function run() {
    var raw = box.value.replace(/^\s*Bearer\s+/i, "").trim();
    if (raw === "") { clearOut(); if (window.Dot) { window.Dot.context("start"); } return; }

    var result = C.inspect(raw);
    var d = result.decode;
    renderSplit(d.segments, d.ok);

    var st = STATUS[result.status] || STATUS.undecodable;
    statusBox.className = "status " + st.cls;
    statusBox.textContent = st.text;
    statusBox.hidden = false;

    if (d.header) {
      headerBox.innerHTML = "<pre>" + esc(JSON.stringify(d.header, null, 2)) + "</pre>";
      headerBox.hidden = false;
    } else headerBox.hidden = true;

    renderClaims(result.claims);
    renderWarnings(result.warnings);

    // The signature check is offered only when it can actually be done here: a
    // HS256 token, where the secret alone verifies it.
    var alg = d.header && d.header.alg;
    if (alg === "HS256" && d.ok) {
      verifyWrap.hidden = false;
      verifyWrap.dataset.h = d.segments.header;
      verifyWrap.dataset.p = d.segments.payload;
      verifyWrap.dataset.s = d.segments.signature;
    } else {
      verifyWrap.hidden = true;
    }

    if (window.Dot) {
      window.Dot.context(st.ctx);
      window.Dot.react(st.mood);
    }
  }

  // HS256 check with the Web Crypto API. Signs header.payload with the secret and
  // compares base64url to the signature that is already on the token.
  function b64urlFromBytes(buf) {
    var bytes = new Uint8Array(buf), str = "";
    for (var i = 0; i < bytes.length; i++) str += String.fromCharCode(bytes[i]);
    return btoa(str).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
  }

  async function verify() {
    var secret = secretBox.value;
    if (secret === "") { verifyOut.textContent = "Type the secret to check it."; verifyOut.className = "verify-out"; return; }
    if (!window.crypto || !window.crypto.subtle) { verifyOut.textContent = "This browser has no Web Crypto, so the check can't run here."; return; }
    var h = verifyWrap.dataset.h, p = verifyWrap.dataset.p, s = verifyWrap.dataset.s;
    try {
      var enc = new TextEncoder();
      var key = await crypto.subtle.importKey("raw", enc.encode(secret),
        { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      var mac = await crypto.subtle.sign("HMAC", key, enc.encode(h + "." + p));
      var ours = b64urlFromBytes(mac);
      if (ours === s) {
        verifyOut.textContent = "Signature checks out with this secret. The token has not been changed.";
        verifyOut.className = "verify-out v-ok";
        if (window.Dot) window.Dot.react("happy");
      } else {
        verifyOut.textContent = "Signature does not match this secret. Either the secret is wrong or the token was changed.";
        verifyOut.className = "verify-out v-bad";
        if (window.Dot) window.Dot.react("worried");
      }
    } catch (e) {
      verifyOut.textContent = "Could not run the check on this token.";
      verifyOut.className = "verify-out v-bad";
    }
  }

  box.addEventListener("input", run);
  $("verify-go").addEventListener("click", verify);
  secretBox.addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); verify(); } });

  $("sample").addEventListener("click", function () {
    box.value = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxYTJiM2MiLCJuYW1lIjoiQWRhIExvdmVsYWNlIiwicm9sZSI6ImVuZ2luZWVyIiwiaXNzIjoiY2xhaW13ZWxsLWRlbW8iLCJpYXQiOjE3NjUwMDAwMDAsIm5iZiI6MTc2NTAwMDAwMCwiZXhwIjoyMDAwMDAwMDAwLCJqdGkiOiI5ZjhlIn0.X506G3FBzm1DpNxQhYS0XyiI6dKAthw7wwGRJTNMtIM";
    run();
    box.focus();
  });
  $("clear").addEventListener("click", function () { box.value = ""; clearOut(); box.focus(); if (window.Dot) window.Dot.context("start"); });

  clearOut();
})();
