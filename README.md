# Claimwell

[![test](https://github.com/johanthegoatt/claimwell/actions/workflows/test.yml/badge.svg)](https://github.com/johanthegoatt/claimwell/actions/workflows/test.yml)

Paste a JSON Web Token and Claimwell splits it on its dots, decodes the header
and payload, reads each claim back in plain words, tells you whether it is still
in date, and can check an `HS256` signature against a secret you paste. It runs
entirely in the browser.

A JWT is three base64url chunks joined by dots:

```
header . payload . signature
```

The header and payload are base64url-encoded JSON; the signature is raw bytes
over the first two parts and only means something to whoever holds the key. The
header and payload are **encoded, not encrypted**, so anyone who has the token
can read them. Claimwell makes that plain, and it never asks for the secret
just to read a token.

## What it shows

- The three parts, coloured, so you can see where each one starts and ends.
- The header, pretty-printed.
- The payload claim by claim, with the seven registered claims from
  [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) labelled in plain words
  (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`), and `exp`, `nbf` and `iat`
  turned into UTC dates with a rough "in 3 days" or "2 hours ago".
- The common non-registered claims from [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
  and OAuth access tokens ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068))
  labelled too, so you can read an ID token or an access token (`azp`, `nonce`,
  `auth_time`, `acr`, `amr`, `at_hash`, `scope`, `email`, `name`...) without a
  spec open beside you. A `typ: at+jwt` header is called out as an access token.
- A verdict: in date, expired, not valid yet, or no expiry set.
- Flags for the things that bite: `alg: none` (no signature at all, which a
  server must reject), a token with no `exp`, one already expired, one not valid
  yet, and a lifetime longer than a year.
- Flags for the header telling the verifier where to get its key: `jku`/`x5u`
  (a URL to fetch the key from, only safe if the host is already trusted) and
  `jwk`/`x5c` (the token carrying its own key, which a server must never trust to
  verify the token itself). Both are standard JWT attack surface
  ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) §4.1, OWASP JWT guidance).
- Flags for timestamps that don't add up: `exp` at or before `iat` (expired on
  arrival), `nbf` at or after `exp` (no window when it is valid), and an `iat`
  set in the future (a clock ahead, or a tampered token).
- A size warning, because where a token is kept caps how big it can be: over
  ~4 KB it won't fit in one browser cookie, and over ~8 KB it can be dropped or
  rejected (400/431) by servers and proxies that cap the request header.

## Checking an HS256 signature

When the header says `alg: HS256`, the token is signed with one shared secret,
so the secret alone proves it has not been changed. Type the secret in and
Claimwell signs `header.payload` with the Web Crypto API and compares the result
to the signature already on the token. The sample token's secret is `s3cr3t`.

## How the decode works

The base64url decoder, the claim reader and the expiry logic live in
[`src/core.js`](src/core.js) with no DOM and no network, so the same file runs in
the page and under `node --test`. `exp`, `nbf` and `iat` are read as seconds
since 1970 UTC against a "now" the caller passes in, which is what keeps the
tests the same on every machine.

Worked example, a token that carries `{"exp": 2000000000}` inspected on
1 Jan 2024:

```js
const C = require("./src/core.js");
const r = C.inspect(token, Date.UTC(2024, 0, 1));
r.status;            // "valid"
r.claims[0];         // { key: "exp", when: "18 May 2033, 03:33 UTC", rel: "in 9 years", ... }
```

## Privacy

Everything happens in your browser. The page is served with a
Content-Security-Policy whose `connect-src 'none'` blocks every network
connection, so a pasted token or secret cannot leave the page even by accident.

## Run the tests

```
npm test
```

## Licence

MIT.
