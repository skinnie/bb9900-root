# Round 5 Task 5 — Regression and Test Matrix

**Author**: Claude (offline analysis)  
**Date**: 2026-12-25  
**Scope**: Testing documentation.

---

## Current Verified State

As of R0146441 (2026-12-25 01:52 UTC), the following are **confirmed working**:

| Feature | Test | Result |
|---------|------|--------|
| TLS 1.2 baseline | ClientHello cv=0303 | Pass |
| SHA-256 PRF | analyze3 dig=sha256 | Pass |
| HMAC-SHA1 record MAC | analyze3 mac=sha1 macok=True | Pass |
| Explicit IV framing | Finished len=64 | Pass |
| SNI extension | 8443 SNI_CB logged | Pass |
| signature_algorithms ext | GitHub accepts ClientHello | Pass |
| 0x003C cipher suite | 8447 AES128-SHA256 | Pass |
| Trust bypass (0e 1f) | No cert warning | Pass |
| XHR 200 to local servers | S290 beacons | Pass |
| Google favicon | TPROBE2_GOOGLE_LOAD | Pass |
| Cloudflare | S290_CLOUDFLARE_OK | Pass |
| GitHub | S290_GITHUB_OK | Pass |

---

## Test Matrix

### Category 1: TLS Handshake Regression

After any patch change, verify these on a fresh boot:

| Test ID | Description | Method | Expected |
|---------|-------------|--------|----------|
| H1 | ClientHello version | capture.log | cv=0303 (TLS 1.2) |
| H2 | ClientHello SNI | capture.log | ext=00 00 ... hostname |
| H3 | ClientHello sigalgs | capture.log | ext=00 0d 0004 0002 0401 |
| H4 | ClientHello 0x003C | capture.log | cipher 00 3c in list |
| H5 | Finished explicit IV | capture.log | RECV3 len=64 |
| H6 | MAC verification | analyze3.py | macok=True |
| H7 | Finished verify | analyze3.py | vdmatch=True |
| H8 | Server CCS/Finished | server8445.log | TLS_OK |
| H9 | HTTP 200 | XHR beacon | status=200 |

### Category 2: Local Server Tests

| Test ID | Server | Port | Cipher | Purpose |
|---------|--------|------|--------|---------|
| L1 | server8443.py | 8443 | AES128-SHA | SNI verification |
| L2 | server8445.py | 8445 | AES128-SHA | Basic TLS 1.2 |
| L3 | server8447.py | 8447 | AES128-SHA256 | 0x003C verification |
| L4 | server8448.py | 8448 | RSA-4096 | Large key test |
| L5 | server8449.py | 8449 | 3-cert chain | Chain handling |
| L6 | server8450.py | 8450 | 5882-byte cert | Large Certificate |

### Category 3: Public Site Tests

| Test ID | Site | Expected | Notes |
|---------|------|----------|-------|
| P1 | google.com | Load | No SNI required |
| P2 | cloudflare.com | Load | No SNI required |
| P3 | github.com | Load | Requires 0x003C + sigalgs |
| P4 | apple.com | Load | May need trust bypass |
| P5 | example.com | Load | SNI required |
| P6 | wikipedia.org | Fail | Needs ECDHE |
| P7 | amazon.com | Load | Should work with current stack |
| P8 | microsoft.com | Load | Should work |

### Category 4: Browser Functionality

| Test ID | Description | Method | Expected |
|---------|-------------|--------|----------|
| B1 | Page navigation | Manual | No crash |
| B2 | Multiple HTTPS loads | Manual | No EGL error |
| B3 | Back button | Manual | Returns to previous page |
| B4 | Bookmark save | Manual | Bookmark persists |
| B5 | Home screen shortcut | reentry.html | Launches correctly |
| B6 | Form submission | HTTPS POST | 200 response |
| B7 | Cookie handling | Set-Cookie | Persists across requests |

### Category 5: Session Resumption

| Test ID | Description | Method | Expected |
|---------|-------------|--------|----------|
| R1 | Same-session reconnect | Rapid HTTPS × 2 | Second faster |
| R2 | Session ticket | capture.log | NewSessionTicket present |
| R3 | Resumed handshake | capture.log | Abbreviated handshake |
| R4 | Cross-boot session | Reboot + connect | Full handshake (expected) |

**Note**: Session resumption may not work with current patches. The stock session ID/ticket handling may be incompatible with our TLS 1.2 modifications. This is a known limitation, not a regression.

### Category 6: App HTTPS

| Test ID | App | Expected | Notes |
|---------|-----|----------|-------|
| A1 | Stock Email | TBD | May use different SSL path |
| A2 | BBM | TBD | Enterprise features |
| A3 | App World | Likely fail | Old RIM servers |
| A4 | Twitter app | TBD | If still functional |
| A5 | Third-party apps | TBD | Depends on SSL API used |

**Note**: Apps that use `net_rim_crypto` SSL APIs should benefit from our patches. Apps that bundle their own TLS (rare on BB) would not.

---

## Test Automation

### Existing Tools

| Tool | Location | Purpose |
|------|----------|---------|
| analyze3.py | /tmp/opencode/tls12/ | Capture analysis |
| dyn_server_v2.py | /tmp/opencode/web/ | Stage server |
| server8443.py | /tmp/opencode/tls12/ | SNI test server |
| server8445.py | /tmp/opencode/tls12/ | Basic TLS server |
| stage_snitrust.js | templates/ | SNI+trust patch stage |

### Recommended Additions

1. **test_matrix.py**: Automated runner that:
   - Waits for stage completion beacon
   - Runs analyze3.py on capture.log
   - Checks all H1-H9 criteria
   - Reports pass/fail summary

2. **public_probe.js**: Stage that tests P1-P8 sites and beacons results:
   ```javascript
   var sites = ['google.com','cloudflare.com','github.com',...];
   for (var i=0; i<sites.length; i++) {
       try {
           var x = new XMLHttpRequest();
           x.open('GET', 'https://'+sites[i]+'/favicon.ico', false);
           x.send();
           beacon(sites[i] + '_' + x.status);
       } catch(e) {
           beacon(sites[i] + '_ERR');
       }
   }
   ```

3. **regression_runner.sh**: Full test sequence:
   ```bash
   # 1. Fresh boot (manual)
   # 2. Run stages
   curl http://192.168.1.68:8080/reentry
   # 3. Wait for S290_DONE beacon
   grep S290_DONE beacons.log
   # 4. Run analyze3
   python3 analyze3.py capture.log | grep -E 'macok|vdmatch'
   # 5. Check public sites
   grep -E 'GOOGLE|CLOUDFLARE|GITHUB' beacons.log
   ```

---

## Known Limitations

| Limitation | Impact | Workaround |
|------------|--------|------------|
| RAM-only patches | Lost on reboot | Re-run stages |
| No ECDHE | Wikipedia fails | Future work |
| No GCM | Some sites may prefer | CBC suites accepted |
| No ECDSA verify | Some certs | Trust bypass covers |
| Session resumption | May not work | Full handshake each time |
| Predictable IV | Security concern | Swap to random later |

---

## Pre-Release Checklist

Before declaring the TLS 1.2 patch "stable":

- [ ] Fresh boot → full pipeline → Google/Cloudflare/GitHub all load
- [ ] 10 consecutive page loads without EGL crash
- [ ] analyze3 shows macok=True vdmatch=True on all captures
- [ ] No server8445 errors (BAD_RECORD_MAC, etc.)
- [ ] Email app connects to test server (if applicable)
- [ ] Browser back button works after HTTPS page
- [ ] Form POST over HTTPS succeeds

---

## Summary

The current test coverage focuses on handshake correctness (H1-H9) and public site compatibility (P1-P8). Browser functionality (B1-B7) and app HTTPS (A1-A5) need manual verification.

**Highest priority gaps**:
1. Wikipedia/ECDHE sites — requires Task 2 work
2. Session resumption — may be broken, needs investigation
3. App-level HTTPS — needs Email/BBM testing

**Recommendation**: Create a simple beacon-based public site probe stage to automate P1-P8 testing after each patch iteration.

Deliverable: This test matrix document.
