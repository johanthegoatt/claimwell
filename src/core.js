// Claimwell core: take a JSON Web Token, split it into its three parts, decode
// the header and payload, read the claims back in plain words, and say whether
// the token is in date. No DOM and no network in here, so the same file runs in
// the page and under `node --test`.
//
// A JWT is three base64url chunks joined by dots:
//
//     header . payload . signature
//     eyJhbGci... . eyJzdWIi... . X506G3F...
//
// The header and payload are base64url-encoded JSON. The signature is raw bytes
// and only means something to whoever holds the key, so Claimwell shows it but
// does not pretend to read it. Verifying it (for HS256) happens in the page with
// the Web Crypto API and a secret you paste; the decode and the plain-words read
// below never need the secret and never touch the network.
//
// Times in a JWT (exp, nbf, iat) are seconds since 1970 UTC. Claimwell turns each
// into a readable date plus a rough "in 3 days" or "2 hours ago" worked against a
// "now" that the caller passes in, so the tests are the same on any machine.
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.Claimwell = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  // base64url (dash and underscore, padding optional) into an array of byte
  // values. Throws on any character that is not part of the alphabet.
  function b64urlToBytes(input) {
    var s = String(input).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    var body = s.replace(/=+$/, "");
    if (/[^A-Za-z0-9+/]/.test(body)) throw new Error("not base64url");
    var out = [], buffer = 0, bits = 0;
    for (var i = 0; i < body.length; i++) {
      var idx = B64.indexOf(body.charAt(i));
      buffer = (buffer << 6) | idx;
      bits += 6;
      if (bits >= 8) { bits -= 8; out.push((buffer >> bits) & 0xff); }
    }
    return out;
  }

  // bytes that are UTF-8 into a JS string, so a name with an accent or an emoji
  // in a claim comes back the way it went in.
  function bytesToUtf8(bytes) {
    var out = "", i = 0;
    while (i < bytes.length) {
      var c = bytes[i++], cp;
      if (c < 0x80) cp = c;
      else if (c >> 5 === 0x6) cp = ((c & 0x1f) << 6) | (bytes[i++] & 0x3f);
      else if (c >> 4 === 0xe) cp = ((c & 0x0f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f);
      else if (c >> 3 === 0x1e) cp = ((c & 0x07) << 18) | ((bytes[i++] & 0x3f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f);
      else cp = 0xfffd;
      if (cp > 0xffff) { cp -= 0x10000; out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff)); }
      else out += String.fromCharCode(cp);
    }
    return out;
  }

  function base64UrlToString(s) { return bytesToUtf8(b64urlToBytes(s)); }

  // The registered claim names from RFC 7519, with a plain-words label for each.
  var REGISTERED = {
    iss: "Issuer, who made this token",
    sub: "Subject, who or what the token is about",
    aud: "Audience, who the token is meant for",
    exp: "Expires",
    nbf: "Not valid before",
    iat: "Issued at",
    jti: "Token ID"
  };

  // Claims that aren't in RFC 7519 but turn up on nearly every real token: the
  // OpenID Connect ID-token and profile claims (OpenID Connect Core 1.0, sections
  // 2 and 5.1) and the OAuth access-token claims (RFC 9068). Labelled so you can
  // read an ID token or an access token without a spec open beside you.
  var COMMON = {
    azp: "Authorized party, the client the token was issued to",
    nonce: "Nonce, ties the token back to one login request (replay guard)",
    auth_time: "When the user actually signed in",
    acr: "How strongly the user was authenticated (assurance level)",
    amr: "How the user signed in (password, OTP, passkey...)",
    at_hash: "A hash of the access token, to bind the two together",
    c_hash: "A hash of the authorization code",
    sid: "Session ID at the login provider",
    scope: "The scopes (permissions) this token carries",
    client_id: "The client this access token was issued to",
    email: "Email address",
    email_verified: "Whether the provider has verified the email",
    name: "Full name",
    given_name: "First name",
    family_name: "Last name",
    preferred_username: "The username the user goes by",
    picture: "Profile picture URL",
    locale: "Preferred language / region",
    roles: "Roles the app granted (app-specific, not a standard claim)",
    groups: "Groups the user is in (app-specific, not a standard claim)"
  };
  var TIME_CLAIMS = { exp: true, nbf: true, iat: true, auth_time: true };

  // Split and decode. Always returns an object; errors are collected, not thrown,
  // so the page can show what it managed to read even from a broken token.
  function decodeToken(token) {
    var res = {
      ok: false, parts: 0,
      header: null, payload: null,
      segments: { header: "", payload: "", signature: "" },
      errors: []
    };
    if (typeof token !== "string" || token.trim() === "") {
      res.errors.push("Paste a token to inspect.");
      return res;
    }
    var bits = token.trim().split(".");
    res.parts = bits.length;
    res.segments.header = bits[0] || "";
    res.segments.payload = bits[1] || "";
    res.segments.signature = bits[2] || "";

    // A five-part token is a JWE: an encrypted token, not a signed one. The parts
    // are header, encrypted key, iv, ciphertext and tag, and only the header is
    // readable. Say so instead of treating it as a broken JWT.
    if (bits.length === 5) {
      res.jwe = true;
      try {
        res.header = JSON.parse(base64UrlToString(bits[0] || ""));
        if (res.header === null || typeof res.header !== "object") throw new Error("not an object");
      } catch (e) { res.header = null; res.errors.push("The header did not decode as base64url JSON."); }
      return res;
    }

    if (bits.length !== 3) {
      res.errors.push("A JWT has three parts split by dots (header.payload.signature). This one has " + bits.length + ".");
    }
    try {
      res.header = JSON.parse(base64UrlToString(bits[0] || ""));
      if (res.header === null || typeof res.header !== "object") throw new Error("not an object");
    } catch (e) { res.header = null; res.errors.push("The header did not decode as base64url JSON."); }
    try {
      res.payload = JSON.parse(base64UrlToString(bits[1] || ""));
      if (res.payload === null || typeof res.payload !== "object") throw new Error("not an object");
    } catch (e) { res.payload = null; res.errors.push("The payload did not decode as base64url JSON."); }
    res.ok = bits.length === 3 && res.header !== null && res.payload !== null;
    return res;
  }

  function pad2(n) { return (n < 10 ? "0" : "") + n; }
  var MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

  function formatUTC(sec) {
    var d = new Date(sec * 1000);
    return pad2(d.getUTCDate()) + " " + MONTHS[d.getUTCMonth()] + " " + d.getUTCFullYear() +
      ", " + pad2(d.getUTCHours()) + ":" + pad2(d.getUTCMinutes()) + " UTC";
  }

  // A rough, friendly gap. deltaSec > 0 is in the future, < 0 is in the past.
  function relTime(deltaSec) {
    var past = deltaSec < 0;
    var s = Math.abs(Math.round(deltaSec));
    if (s < 45) return past ? "just now" : "in a few seconds";
    var units = [["year", 31536000], ["month", 2592000], ["day", 86400], ["hour", 3600], ["minute", 60]];
    for (var i = 0; i < units.length; i++) {
      var n = Math.round(s / units[i][1]);
      if (s >= units[i][1]) {
        var phrase = n + " " + units[i][0] + (n === 1 ? "" : "s");
        return past ? phrase + " ago" : "in " + phrase;
      }
    }
    return past ? "just now" : "in a few seconds";
  }

  // Turn the payload into readable rows. Registered claims get their label and,
  // for the three time claims, a date and a relative gap. Everything else is
  // passed through under its own key so custom claims still show.
  function humanizeClaims(payload, nowMs) {
    if (!payload || typeof payload !== "object") return [];
    var now = Math.floor((nowMs == null ? Date.now() : nowMs) / 1000);
    var rows = [];
    Object.keys(payload).forEach(function (key) {
      var value = payload[key];
      var known = REGISTERED[key] || COMMON[key] || key;
      var row = {
        key: key, label: known, value: value,
        registered: !!REGISTERED[key], common: !REGISTERED[key] && !!COMMON[key]
      };
      if (TIME_CLAIMS[key] && typeof value === "number") {
        row.when = formatUTC(value);
        row.rel = relTime(value - now);
        row.isTime = true;
      }
      rows.push(row);
    });
    return rows;
  }

  // The verdict and the flags. All of it is derived, so the page can render it
  // straight. nowMs is injectable for the tests.
  function inspect(token, nowMs) {
    var decode = decodeToken(token);
    var now = Math.floor((nowMs == null ? Date.now() : nowMs) / 1000);
    var out = { decode: decode, status: "undecodable", claims: [], warnings: [] };
    function warn(level, text) { out.warnings.push({ level: level, text: text }); }

    var h = decode.header, p = decode.payload;

    // An encrypted token (JWE): read the header, say it is encrypted, and stop.
    if (decode.jwe) {
      out.status = "encrypted";
      warn("info", "This is a JWE, an encrypted token, not a signed JWT. The body is encrypted, so it cannot be read here without the key.");
      if (h && h.alg) warn("info", "The key is wrapped with " + h.alg + (h.enc ? " and the body is encrypted with " + h.enc : "") + ".");
      return out;
    }
    if (h && typeof h.alg === "string") {
      var alg = h.alg;
      if (alg.toLowerCase() === "none") {
        warn("high", "The header says alg: none, so this token carries no signature. A server that accepts it would trust anything. Reject alg none.");
      } else if (/^HS\d+$/.test(alg)) {
        warn("info", alg + " signs with one shared secret, so anyone who has the secret can mint tokens. Keep it on the server, never in a browser or app bundle.");
      } else if (/^(RS|PS|ES|EdDSA)/.test(alg)) {
        warn("info", alg + " signs with a private key and is checked with the matching public key, so only the issuer can mint tokens.");
      }
      if (h.typ === "at+jwt" || h.typ === "application/at+jwt") {
        warn("info", "The header typ is at+jwt, so this is an OAuth 2.0 access token (RFC 9068), not an OIDC ID token. Expect scope, client_id and azp rather than profile claims.");
      } else if (h.typ && h.typ !== "JWT") {
        warn("info", "The header typ is " + h.typ + ", not the usual JWT.");
      }
      if (h.kid) warn("info", "The header names a key id (kid): " + h.kid + ". The server uses it to pick which key verifies the token.");
      if (h.jku || h.x5u) {
        var urlParam = h.jku ? "jku" : "x5u";
        warn("high", "The header gives a URL (" + urlParam + ") for the key that verifies this token. A server that follows it must accept only keys from a host it already trusts, or an attacker can host their own key there and have a forged token accepted.");
      }
      if (h.jwk || h.x5c) {
        var keyParam = h.jwk ? "jwk" : "x5c";
        warn("high", "The token carries its own verifying key (" + keyParam + "). A server must never check a token with a key the token itself supplies: anyone could then sign their own token and have it accepted. The key must come from the server's own trusted set.");
      }
      if (h.crit) {
        warn("info", "The header marks some extensions as critical (crit). A verifier that does not understand every name listed here must reject the token rather than ignore them.");
      }
    }

    if (p) {
      out.claims = humanizeClaims(p, nowMs);
      var hasExp = typeof p.exp === "number";
      var hasNbf = typeof p.nbf === "number";
      var expired = hasExp && p.exp <= now;
      var notYet = hasNbf && p.nbf > now;
      if (!decode.ok) out.status = "undecodable";
      else if (expired) out.status = "expired";
      else if (notYet) out.status = "notyet";
      else if (!hasExp && !hasNbf) out.status = "nodates";
      else out.status = "valid";

      if (expired) warn("warn", "Expired " + relTime(p.exp - now) + " (" + formatUTC(p.exp) + ").");
      if (notYet) warn("warn", "Not valid yet. It starts " + relTime(p.nbf - now) + " (" + formatUTC(p.nbf) + ").");
      if (!hasExp) warn("warn", "No exp claim, so this token never expires on its own. Short lifetimes are safer.");
      var hasIat = typeof p.iat === "number";
      if (hasExp && hasIat && p.exp - p.iat > 31536000) {
        warn("info", "The lifetime from iat to exp is over a year. That is a long time for one token to stay usable.");
      }
      if (hasExp && hasIat && p.exp <= p.iat) {
        warn("high", "exp is at or before iat, so the token is already expired the moment it is issued. That is almost always a bug in whatever minted it.");
      }
      if (hasNbf && hasExp && p.nbf >= p.exp) {
        warn("high", "nbf is at or after exp, so there is no window in which this token is valid.");
      }
      if (hasIat && p.iat > now + 60) {
        warn("warn", "iat is in the future (" + relTime(p.iat - now) + "). Either the issuer's clock is ahead of yours or the token was tampered with. Allow only a small amount of clock skew.");
      }
    } else if (decode.ok) {
      out.status = "nodates";
    }

    // Size matters because of where a token is kept. A browser cookie holds about
    // 4 KB, and most servers and proxies cap a whole request header at around 8 KB
    // by default (nginx 8k, Apache ~8190), so a large token can be dropped or the
    // request rejected with a 4xx before the app ever reads it.
    if (typeof token === "string") {
      var size = token.trim().length;
      if (size > 8192) {
        warn("high", "This token is " + size + " bytes, over the ~8 KB a request header is usually allowed (nginx, Apache and many proxies). Sending it can fail with a 400 or 431 before your app sees it. Trim the claims, or keep the data server-side and put a reference in the token.");
      } else if (size > 4096) {
        warn("warn", "This token is " + size + " bytes, over the ~4 KB a browser allows in a single cookie, so it cannot be stored in one cookie as-is. Shrink it or keep it somewhere other than a cookie.");
      }
    }
    return out;
  }

  return {
    base64UrlToString: base64UrlToString,
    b64urlToBytes: b64urlToBytes,
    decodeToken: decodeToken,
    humanizeClaims: humanizeClaims,
    inspect: inspect,
    relTime: relTime,
    formatUTC: formatUTC,
    REGISTERED: REGISTERED,
    COMMON: COMMON
  };
});
