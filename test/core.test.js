"use strict";
var test = require("node:test");
var assert = require("node:assert");
var C = require("../src/core.js");

// Build real tokens in the test so the fixtures are honest base64url, not typed
// by hand. We only need header and payload to be valid; the signature is any
// string because the decode and the plain-words read never check it.
function b64url(obj) {
  return Buffer.from(JSON.stringify(obj)).toString("base64")
    .replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function token(header, payload, sig) {
  return b64url(header) + "." + b64url(payload) + "." + (sig || "sig");
}

// A fixed "now": 1 Jan 2024, 00:00 UTC.
var NOW = Date.UTC(2024, 0, 1, 0, 0, 0);
var NOW_SEC = Math.floor(NOW / 1000);

test("base64url decodes url-safe text with no padding", function () {
  // "subject?" base64url encodes with - and _ and no trailing =
  var enc = Buffer.from("subject?okay>>").toString("base64")
    .replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
  assert.strictEqual(C.base64UrlToString(enc), "subject?okay>>");
});

test("base64url decodes UTF-8 (accents and emoji survive)", function () {
  var text = "Adá Lovelace 🧮";
  var enc = Buffer.from(text).toString("base64")
    .replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
  assert.strictEqual(C.base64UrlToString(enc), text);
});

test("decodeToken reads the header and payload", function () {
  var t = token({ alg: "HS256", typ: "JWT" }, { sub: "42", name: "Ada" });
  var r = C.decodeToken(t);
  assert.ok(r.ok);
  assert.strictEqual(r.parts, 3);
  assert.strictEqual(r.header.alg, "HS256");
  assert.strictEqual(r.payload.name, "Ada");
});

test("decodeToken flags the wrong number of parts", function () {
  var r = C.decodeToken("aaa.bbb");
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.parts, 2);
  assert.ok(r.errors.some(function (e) { return /three parts/.test(e); }));
});

test("decodeToken reports a payload that is not base64url JSON", function () {
  var good = b64url({ alg: "none" });
  var r = C.decodeToken(good + ".!!!not-base64!!!.sig");
  assert.strictEqual(r.ok, false);
  assert.ok(r.errors.some(function (e) { return /payload/.test(e); }));
});

test("empty input asks for a token instead of throwing", function () {
  var r = C.decodeToken("   ");
  assert.strictEqual(r.ok, false);
  assert.ok(r.errors.length >= 1);
});

test("relTime reads past and future", function () {
  assert.strictEqual(C.relTime(-7200), "2 hours ago");
  assert.strictEqual(C.relTime(3 * 86400), "in 3 days");
  assert.strictEqual(C.relTime(10), "in a few seconds");
  assert.strictEqual(C.relTime(-5), "just now");
});

test("formatUTC prints a readable UTC date", function () {
  assert.strictEqual(C.formatUTC(NOW_SEC), "01 Jan 2024, 00:00 UTC");
});

test("humanizeClaims labels registered claims and dates the time claims", function () {
  var rows = C.humanizeClaims({ iss: "me", exp: NOW_SEC + 3600, custom: "x" }, NOW);
  var iss = rows.find(function (r) { return r.key === "iss"; });
  var exp = rows.find(function (r) { return r.key === "exp"; });
  var custom = rows.find(function (r) { return r.key === "custom"; });
  assert.match(iss.label, /Issuer/);
  assert.strictEqual(exp.isTime, true);
  assert.strictEqual(exp.rel, "in 1 hour");
  assert.strictEqual(custom.registered, false);
});

test("humanizeClaims labels common OIDC claims without calling them registered", function () {
  var rows = C.humanizeClaims({ sub: "1", azp: "web", nonce: "n1", scope: "openid email" }, NOW);
  var azp = rows.find(function (r) { return r.key === "azp"; });
  var scope = rows.find(function (r) { return r.key === "scope"; });
  var sub = rows.find(function (r) { return r.key === "sub"; });
  assert.strictEqual(azp.common, true);
  assert.strictEqual(azp.registered, false);
  assert.match(azp.label, /Authorized party/);
  assert.match(scope.label, /scopes/);
  assert.strictEqual(sub.registered, true); // still an RFC 7519 claim, not "common"
  assert.strictEqual(sub.common, false);
});

test("auth_time is dated like the other time claims", function () {
  var rows = C.humanizeClaims({ auth_time: NOW_SEC - 300 }, NOW);
  var at = rows.find(function (r) { return r.key === "auth_time"; });
  assert.strictEqual(at.isTime, true);
  assert.strictEqual(at.rel, "5 minutes ago");
});

test("an unknown claim is left plain, neither registered nor common", function () {
  var rows = C.humanizeClaims({ wibble: "x" }, NOW);
  var w = rows.find(function (r) { return r.key === "wibble"; });
  assert.strictEqual(w.registered, false);
  assert.strictEqual(w.common, false);
  assert.strictEqual(w.label, "wibble");
});

test("inspect notes an at+jwt header as an OAuth access token", function () {
  var t = token({ alg: "RS256", typ: "at+jwt" }, { sub: "1", scope: "read", exp: NOW_SEC + 60 });
  var r = C.inspect(t, NOW);
  assert.ok(r.warnings.some(function (w) { return /access token \(RFC 9068\)/.test(w.text); }));
});

test("inspect marks a live token valid", function () {
  var t = token({ alg: "HS256", typ: "JWT" }, { sub: "1", iat: NOW_SEC - 60, exp: NOW_SEC + 3600 });
  var r = C.inspect(t, NOW);
  assert.strictEqual(r.status, "valid");
});

test("inspect marks an expired token expired and warns", function () {
  var t = token({ alg: "HS256" }, { exp: NOW_SEC - 3600 });
  var r = C.inspect(t, NOW);
  assert.strictEqual(r.status, "expired");
  assert.ok(r.warnings.some(function (w) { return w.level === "warn" && /Expired/.test(w.text); }));
});

test("inspect marks a not-yet-valid token notyet", function () {
  var t = token({ alg: "HS256" }, { nbf: NOW_SEC + 3600, exp: NOW_SEC + 7200 });
  var r = C.inspect(t, NOW);
  assert.strictEqual(r.status, "notyet");
});

test("inspect raises alg: none as a high warning", function () {
  var t = token({ alg: "none" }, { sub: "1", exp: NOW_SEC + 60 });
  var r = C.inspect(t, NOW);
  assert.ok(r.warnings.some(function (w) { return w.level === "high" && /alg: none/.test(w.text); }));
});

test("inspect warns when there is no exp", function () {
  var t = token({ alg: "HS256" }, { sub: "1" });
  var r = C.inspect(t, NOW);
  assert.strictEqual(r.status, "nodates");
  assert.ok(r.warnings.some(function (w) { return /never expires/.test(w.text); }));
});

test("inspect notes an HS algorithm uses a shared secret", function () {
  var t = token({ alg: "HS256" }, { sub: "1", exp: NOW_SEC + 60 });
  var r = C.inspect(t, NOW);
  assert.ok(r.warnings.some(function (w) { return /shared secret/.test(w.text); }));
});

test("inspect flags a lifetime longer than a year", function () {
  var t = token({ alg: "RS256" }, { iat: NOW_SEC, exp: NOW_SEC + 40000000 });
  var r = C.inspect(t, NOW);
  assert.ok(r.warnings.some(function (w) { return /over a year/.test(w.text); }));
});

// --- An encrypted token (JWE) is five parts, not a broken JWT ---

test("a five-part token is read as a JWE, not an error", function () {
  // header{alg,enc} . encrypted_key . iv . ciphertext . tag  (the last four are
  // raw bytes, so any base64url stands in for them here).
  var jwe = b64url({ alg: "RSA-OAEP", enc: "A256GCM" }) + ".AAAA.BBBB.CCCC.DDDD";
  var d = C.decodeToken(jwe);
  assert.strictEqual(d.jwe, true);
  assert.strictEqual(d.parts, 5);
  assert.strictEqual(d.header.enc, "A256GCM");
  assert.ok(!d.errors.some(function (e) { return /three parts/.test(e); }));
});

test("inspect marks a JWE as encrypted and names the algorithms", function () {
  var jwe = b64url({ alg: "RSA-OAEP", enc: "A256GCM" }) + ".AAAA.BBBB.CCCC.DDDD";
  var r = C.inspect(jwe, NOW);
  assert.strictEqual(r.status, "encrypted");
  assert.ok(r.warnings.some(function (w) { return /JWE/.test(w.text); }));
  assert.ok(r.warnings.some(function (w) { return /A256GCM/.test(w.text); }));
});

test("inspect flags a header that points to a key URL (jku/x5u)", function () {
  var t = token({ alg: "RS256", jku: "https://evil.example/keys.json" }, { sub: "1", exp: NOW_SEC + 3600 });
  var r = C.inspect(t, NOW);
  assert.ok(r.warnings.some(function (w) { return w.level === "high" && /jku/.test(w.text); }));
});

test("inspect flags a token that carries its own key (jwk/x5c)", function () {
  var t = token({ alg: "RS256", x5c: ["MIID..."] }, { sub: "1", exp: NOW_SEC + 3600 });
  var r = C.inspect(t, NOW);
  assert.ok(r.warnings.some(function (w) { return w.level === "high" && /x5c/.test(w.text); }));
});

test("inspect flags exp at or before iat", function () {
  var t = token({ alg: "HS256" }, { sub: "1", iat: NOW_SEC + 100, exp: NOW_SEC + 100 });
  var r = C.inspect(t, NOW);
  assert.ok(r.warnings.some(function (w) { return w.level === "high" && /expired the moment/.test(w.text); }));
});

test("inspect flags nbf at or after exp (no valid window)", function () {
  var t = token({ alg: "HS256" }, { sub: "1", nbf: NOW_SEC + 7200, exp: NOW_SEC + 3600 });
  var r = C.inspect(t, NOW);
  assert.ok(r.warnings.some(function (w) { return w.level === "high" && /no window/.test(w.text); }));
});

test("inspect flags an iat in the future", function () {
  var t = token({ alg: "HS256" }, { sub: "1", iat: NOW_SEC + 86400, exp: NOW_SEC + 90000 });
  var r = C.inspect(t, NOW);
  assert.ok(r.warnings.some(function (w) { return w.level === "warn" && /iat is in the future/.test(w.text); }));
});

test("inspect flags a token too big for one cookie (>4KB)", function () {
  var big = "x".repeat(5000);
  var t = token({ alg: "HS256" }, { sub: "1", data: big, exp: NOW_SEC + 3600 });
  var r = C.inspect(t, NOW);
  assert.ok(r.warnings.some(function (w) { return w.level === "warn" && /4 ?KB|single cookie/.test(w.text); }));
});

test("inspect flags a token too big for a request header (>8KB)", function () {
  var huge = "x".repeat(9000);
  var t = token({ alg: "HS256" }, { sub: "1", data: huge, exp: NOW_SEC + 3600 });
  var r = C.inspect(t, NOW);
  assert.ok(r.warnings.some(function (w) { return w.level === "high" && /8 ?KB|400 or 431/.test(w.text); }));
});

test("inspect does not warn about size for a normal token", function () {
  var t = token({ alg: "HS256" }, { sub: "1", exp: NOW_SEC + 3600 });
  var r = C.inspect(t, NOW);
  assert.ok(!r.warnings.some(function (w) { return /bytes/.test(w.text); }));
});
