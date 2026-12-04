// Dot, the little reader made of three dots, one for each part of a token. Dot
// gives a tip when tapped, smiles when a token checks out, raises a brow at a
// warning, and looks puzzled when the token will not decode. Moods come from the
// app after it inspects a token, never from a timer. What Dot says goes through
// the bubble's live region so a screen reader hears it too.
(function () {
  "use strict";
  var btn = document.getElementById("dot");
  var bubble = document.getElementById("dot-bubble");
  var dock = document.getElementById("dot-dock");
  var hide = document.getElementById("dot-hide");
  if (!btn) { window.Dot = { react: function () {}, context: function () {}, say: function () {} }; return; }

  var baseMood = "calm", tipKey = "start", bubbleTimer = null, flashTimer = null, taps = [], tipAt = {};

  var TIPS = {
    start: [
      "Hi, I'm Dot. Paste a token and I'll split it on its dots and read each part back to you.",
      "Three parts: header, payload, signature. The first two are just base64url JSON, so I can read them. The signature needs the key, so I only show it.",
      "Try the sample below if you don't have a token handy."
    ],
    ok: [
      "iat, nbf and exp are seconds since 1970. I turn them into a date and a rough 'in 3 days' for you.",
      "The payload is readable by anyone, so never put a password or a secret in a claim.",
      "A shorter exp is safer. If a token leaks, a short life limits the damage."
    ],
    warn: [
      "Have a look at the flags. Something here is worth a second thought.",
      "alg: none means the token has no signature at all. A server should always reject it.",
      "Expired or no exp at all are the two I nag about most, for good reason."
    ],
    bad: [
      "I couldn't decode that one. Check it's the whole token and has two dots in it.",
      "The header and payload have to be base64url JSON. A copy that lost a character trips me up.",
      "Paste the token on its own, no 'Bearer ' in front and no quotes around it."
    ]
  };

  function setMood(m) { btn.setAttribute("data-mood", m); }
  function say(text, ms) {
    if (dock.classList.contains("tucked")) return;
    bubble.textContent = text;
    bubble.classList.remove("pop"); void bubble.offsetWidth; bubble.classList.add("pop");
    clearTimeout(bubbleTimer);
    bubbleTimer = setTimeout(function () { bubble.textContent = ""; }, ms || 7000);
  }
  function flash(m, ms) {
    setMood(m);
    clearTimeout(flashTimer);
    flashTimer = setTimeout(function () { setMood(baseMood); }, ms || 1800);
  }
  function tip() {
    var list = TIPS[tipKey] || TIPS.start;
    var i = (tipAt[tipKey] || 0) % list.length;
    tipAt[tipKey] = i + 1;
    say(list[i]);
  }

  btn.addEventListener("click", function () {
    tip();
    var now = Date.now();
    taps = taps.filter(function (t) { return now - t < 1200; });
    taps.push(now);
    if (taps.length >= 5) { taps = []; flash("happy", 1400); say("header, payload, signature, header, payload... ok, I'm dizzy.", 2600); }
  });
  hide.addEventListener("click", function () { dock.classList.add("tucked"); bubble.textContent = ""; });

  window.Dot = {
    react: function (m) { flash(m); },
    context: function (k) { tipKey = k; },
    say: say
  };
})();
