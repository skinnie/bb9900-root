# Requisites for a “new browser” on BlackBerry OS 7.1 (BB 9900)

Date: 2026-12-27. Target device: BlackBerry Bold 9900, BBOS 7.1.0.342
(~1.2 GHz single-core CPU, 768 MB RAM, 640×480 screen; verify exact unit specs).

## Purpose

What would it take to build a new browser / system HTTPS stack on BBOS 7.1 that:

1. Loads arbitrary modern HTTPS pages (TLS 1.2 and ideally TLS 1.3, HTTP/1.1 and HTTP/2).
2. Passes normal **Cloudflare verification** (Managed Challenge / Turnstile / `cf_clearance`)
   rather than being stuck on `403 Cf-Mitigated: challenge`.
3. Lets native apps (Tapatalk-style API clients, email, Java ME `Connector.open`) use the
   same secure transport.

**Important distinction:** system-wide TLS 1.2 is necessary but **not sufficient**.
Cloudflare verification is primarily a browser-engine/JS/DOM/cookie/fingerprint problem.
A thin TLS-only client or a native API client will still receive the challenge HTML.

---

## 1. Transport layer (minimum: TLS 1.2; target: TLS 1.3)

- **Protocols:** TLS 1.2 mandatory; TLS 1.3 strongly recommended (modern edges may prefer it,
  and TLS 1.3/ALPN improve fingerprint legitimacy).
- **Cipher suites:**
  - TLS 1.2: `ECDHE-RSA/ECDSA-AES128-GCM-SHA256`,
    `ECDHE-RSA/ECDSA-AES128-SHA256`, `ECDHE-RSA/ECDSA-AES256-GCM-SHA384`,
    `ECDHE-RSA/ECDSA-CHACHA20-POLY1305` (optional), CBC fallbacks.
  - TLS 1.3: `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
    `TLS_CHACHA20_POLY1305_SHA256`.
- **Key exchange / groups:** X25519, secp256r1 (P-256), secp384r1 (P-384); RSA ≥2048,
  ECDSA P-256/P-384 certificates and chains.
- **Extensions / features:** SNI, ALPN (`h2`, `http/1.1`), `signature_algorithms`
  (RSA-PSS, RSA-PKCS1, ECDSA-SHA256/384/512), supported_versions, extended master secret,
  secure renegotiation, session resumption / tickets, OCSP stapling (optional),
  Encrypted Client Hello (not required).
- **Fingerprint:** a normal-looking ClientHello (cipher order, extensions, GREASE,
  ALPN, key shares) similar to a mainstream browser. A minimal/old ClientHello gets a higher
  bot score even if the handshake succeeds.
- **Validation:** real X.509 path validation (chain, expiry, hostname/SAN, BasicConstraints,
  EKU, key usage), bundled/updatable modern root CA store. **Do not rely on the existing
  `verifyServerCertificate` bypass** for logins or verification.
- **HSTS / secure cookies:** honour HSTS, Secure, HttpOnly, SameSite cookies.
- **Performance:** keep handshakes under a few seconds on the 9900 CPU; support keep-alive
  and session resumption across tabs.

## 2. HTTP layer

- **HTTP/1.1:** full request/response, chunked encoding, keep-alive, redirects
  (301/302/303/307/308), gzip/deflate (Brotli optional), cookies, multipart/form-data.
- **HTTP/2:** strongly recommended (most Cloudflare sites negotiate h2 via ALPN; it also
  makes the client look normal). Needs HPACK and basic flow control/window management.
  HTTP/3/QUIC is not realistic/required on BBOS 7.1.
- **Headers / identity:** coherent `User-Agent`, `Accept`, `Accept-Language`,
  `Sec-Fetch-*` (optional), realistic header order; if you send `Sec-CH-UA` Client Hints,
  keep them consistent with the UA. Do not claim to be a Chrome version you do not resemble
  in JS/TLS fingerprint.
- **CORS / fetch:** correct `Origin`/CORS behavior for XHR/fetch from pages and app webviews.
- **TLS/HTTP debugging hooks:** local packet/byte capture for handshake verification.

## 3. JavaScript engine

Minimum practical target is a modern ES2017+ engine; Cloudflare challenge scripts use
contemporary browser features:

- ES2017+ syntax and runtime: classes, `let`/`const`, arrow functions, template literals,
  destructuring, spread/rest, modules (optional), generators/async-await.
- **Promises**, microtask queue, `async`/`await`, timers (`setTimeout`/`setInterval`).
- **Typed arrays / `ArrayBuffer` / `DataView`**, `BigInt`, `Map`/`Set`/`WeakMap`/`WeakSet`,
  `Symbol`, `Proxy`/`Reflect`.
- `JSON`, `RegExp` (modern features), `TextEncoder`/`TextDecoder`, `URL`/`URLSearchParams`,
  `atob`/`btoa`.
- `eval`/`Function` (challenge scripts are obfuscated and frequently use dynamic code —
  CSP/NOP policies must not break legitimate challenge execution).
- **WebAssembly (WASM)** runtime: recommended and possibly required by some challenge /
  Turnstile builds. Budget CPU/memory for it.
- Event loop, `queueMicrotask`, `requestAnimationFrame`, message events, error handling.
- Worker support (`Worker` / possibly `ServiceWorker`) is recommended; at minimum
  `iframe` + `postMessage` must work well.
- **JIT vs interpreter:** a JIT is not strictly required, but the challenge script is
  large/obfuscated. Benchmark on the actual 9900; an interpreter may take many seconds
  (possibly timing out) and blow the heap.

## 4. HTML / DOM / Web platform APIs

Cloudflare challenge pages are ordinary HTML pages with scripts, iframes, cookies and
browser-API fingerprinting. Needed:

- **HTML5 parsing & DOM** sufficient for modern pages: elements, attributes, forms,
  `<script>`, `<iframe>`, `<canvas>`, `<img>`, `<meta>`, CSS basics (layout/render for
  challenge widgets; full CSS3 layout is a much larger project).
- **Events:** click/pointer/mouse/touch/keyboard/submit/load/error, event bubbling,
  `preventDefault`.
- **Network from JS:** `XMLHttpRequest` and `fetch` with Promises, `Headers`/`Request`/
  `Response` basics, redirects, cookies, CORS.
- **Cookies/storage:** `document.cookie`, Cookie Store semantics (host/path/expiry,
  HttpOnly blocks JS access, Secure, SameSite), `localStorage`, `sessionStorage`,
  probably `IndexedDB` (some challenge proof-of-work/state may use it); cache storage optional.
- **Crypto:** `crypto.getRandomValues`, **`crypto.subtle` (WebCrypto)** for digest/HMAC/
  key operations — likely used by challenge scripts; implement over the system crypto lib.
- **Fingerprinting surfaces needed coherently:** `navigator` (userAgent, language,
  languages, platform, hardwareConcurrency, deviceMemory, webdriver=false),
  `screen`/viewport, timezone (`Intl.DateTimeFormat().resolvedOptions().timeZone`),
  `Intl` basics, `performance.now()`, `canvas` 2D context (text/image reads), WebGL
  context if available (or a coherent fallback), `AudioContext` optional, `MutationObserver`,
  `history`/`location`.
- **Frames/messaging:** iframes, `postMessage`, sandbox attributes enough for Turnstile
  widget and challenge iframe.
- **Forms/input/UI:** visible rendering of the challenge widget and real user
  interaction (clicking Turnstile checkbox / interactive verification) must work; do not
  fake human input or automate challenge solving — Cloudflare may still block or it may
  violate site terms.
- **Download/file/content handling:** MIME type rendering (HTML, text, JSON viewer or
  download), TLS error pages, redirect handling.

## 5. Cloudflare / anti-bot specific requirements

- **Challenge flow:** handle `403` with `Cf-Mitigated: challenge`, execute the challenge
  page/iframe/script, store `cf_clearance` + `__cf_bm`/`__cfruid` cookies, replay the
  original request with the clearance cookie on the same IP/UA/TLS session.
- **Turnstile widget:** embedded iframe + JS API; may require WASM/WebCrypto/canvas;
  real user interaction; visible UI.
- **Consistency:** UA, JS engine fingerprint, TLS JA3/JA4, ALPN/h2 settings, header order,
  timezone/language/screen should look like a normal coherent browser. Random/spoofed
  values are often worse than a consistent honest identity.
- **Reputation:** Cloudflare also scores IP/ASN, request rate, and behavior. Even a
  perfect browser can be challenged; data-center/VPN IPs are challenged more often.
- **Tapatalk-style API case:** `api.tapatalk.com` currently returns
  `403 Cf-Mitigated: challenge`. A native HTTPS client with perfect TLS 1.2 alone cannot
  pass it. Options:
  1. Embed the new browser engine as a **WebView** to render/solve the challenge once,
     then share the clearance cookies with the API client (same UA/IP); or
  2. Use a host-side relay that talks to Cloudflare with a modern client (a proxy — conflicts
     with the “no proxy/system-wide” goal); or
  3. Use endpoints that are not behind a CF challenge.
- **Other verification providers:** reCAPTCHA/hCaptcha/Arkose are even heavier JS/WASM
  and may include audio/canvas; include them in scope if you need general web logins.

## 6. System-wide HTTPS for native apps

- Provide a system TLS library used by Java ME `Connector.open("https://...")` /
  `HttpConnection`, email, and native apps: TLS 1.2 (and ideally 1.3), ALPN/HTTP2 optional
  for API clients, modern root store, SNI, GCM/CBC/ChaCha suites, certificate validation.
- Keep an optional **WebView component** so apps can show a browser-based login/challenge
  page and then reuse its cookie jar (Tapatalk-style).
- Update BBOS trust store or ship a browser/app-managed root bundle; old device roots
  will fail many modern sites without an update path.
- Preserve certificate error warnings; do not silently bypass validation in the production
  browser.

## 7. Hardware / OS practical constraints (BB 9900)

- Single-core ~1.2 GHz CPU and 768 MB RAM: modern JS challenge + WASM + TLS + DOM must fit
  in a small memory budget (aim < ~32–48 MB working set, test real GC pauses).
- BBOS 7.1 runtime/toolchain constraints: developing/porting a C/C++ browser engine on
  7.1 is a major project; confirm available native APIs/JNI before committing to an engine.
- Battery/network latency: keep-alive, HTTP/2 multiplexing, session resumption make a
  noticeable difference on 3G/Wi-Fi.
- Screen 640×480: challenge widgets must be legible/clickable; scale sensibly.
- Storage: certificate store, cookies, cache, IndexedDB quotas.

## 8. Suggested architecture (pragmatic path)

1. **Transport:** BoringSSL/OpenSSL/mbedTLS/wolfSSL-class library exposing TLS 1.2/1.3,
   ALPN, SNI, OCSP, with a normal Chrome/Firefox-like cipher/extension profile;
   HTTP/2 via nghttp2 or similar.
2. **JS:** embed a modern engine (e.g. QuickJS or a newer fork/V8-class if feasible) +
   **custom minimal DOM/Web APIs** (`fetch`, Promises, Canvas, WebCrypto, WASM via wasm3/
   WAMR, cookie/storage jars). Verify challenge scripts actually run within time/memory.
3. **Integration:** Java ME bridge for system HTTPS; WebView component for apps;
   browser UI shell with tabs, URL bar, downloads, TLS error pages.
4. **Validation loop:** Test262 subset + Web Platform Tests + live Cloudflare challenge
   pages, measuring success rate and time on real 9900 hardware.

## 9. Minimum acceptance checklist

- [ ] TLS 1.2 (+1.3 preferred) handshake with ECDSA and RSA certs, P-256/P-384/X25519,
      ALPN h2, modern root validation; bad/expired/wrong-host certs rejected.
- [ ] HTTP/1.1 + HTTP/2 GET/POST, chunked, gzip, redirects, cookies, CORS.
- [ ] ES2017+ JS, Promises/async/fetch, TypedArrays, Proxy/Reflect, TextEncoder,
      URL, WebCrypto, WASM, eval/Function; obfuscated JS loads.
- [ ] DOM + iframe + postMessage + canvas + WebGL/basic fingerprint surfaces coherent.
- [ ] Cookies/storage incl. HttpOnly/Secure/SameSite, `document.cookie`, localStorage,
      IndexedDB; survives redirects.
- [ ] `https://www.cloudflare.com/` loads normally.
- [ ] A Cloudflare **Managed Challenge** page renders, completes interactively (Turnstile
      checkbox if shown), stores `cf_clearance`, and the original request then succeeds.
- [ ] `https://api.tapatalk.com/` challenge renders/solves in the WebView, and subsequent
      JSON API request returns non-challenge response.
- [ ] System Java `Connector.open` HTTPS works to GCM/CBC endpoints (native apps/email).
- [ ] No silent cert bypass in production mode; trust store updatable.
- [ ] Cold-start, memory, and challenge completion time measured on a real 9900.

## 10. What TLS 1.2 alone gets you (for contrast)

- **Works:** ordinary HTTPS pages/APIs/JSON endpoints, non-challenged Cloudflare-fronted
  hosts, GCM/CBC TLS 1.2 handshakes, native API clients if no CF challenge.
- **Does not work:** Cloudflare Managed Challenge / Turnstile / JS-verification-gated
  sites and Tapatalk API; old WebKit lacks the JS/DOM/WebCrypto/WASM/HTTP2/TLS1.3 surface
  Cloudflare expects. The 9900’s current browser also cannot display JSON
  (`api.github.com` shows “can’t be displayed” even when TLS succeeds).
