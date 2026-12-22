# Bold 9900 · TLS 1.2 review

19 December 2026 · Repository revision `e79e581` · BlackBerry OS 7.1

**Verdict.** Keep the unsigned socket experiments. The project has credible evidence for an on-device TLS 1.3 exchange and two separate TLS 1.2 prototypes. I could not substantiate authenticated TLS 1.2 in either prototype or a completed TLS 1.2 request from any stock app. The strongest next experiment is to test the stock browser and an unsigned client independently against the same controlled service.

**Official BlackBerry signing is unavailable.** This review assumes no new vendor signatures, no privileged APIs requiring them and no change to the phone's trust policy. Code signing controls which software can run. Server certificates authenticate remote services. Updating one cannot solve the other.

This is a source and evidence review. I compared the notes, history, Java sources, build scripts and existing COD files. I did not rebuild, flash, install, or run a phone test. “Reported” means the project recorded a result. “Unconfirmed” means I could not match the claim to a specific test result, not that it never happened.

## What the evidence supports

| Claim | Assessment | Evidence |
|---|---|---|
| Unsigned apps cannot open port 443 | **Contradicted on the tested configuration.** A raw socket opened and returned HTTP 400 to a plaintext request. That establishes TCP reachability only. The phone had a modified IT policy. | [Network notes](NOTES.md#L2761) versus [roadmap](TLS12_ROADMAP.md#L73) |
| The native HTTPS error proves a TLS version mismatch | **Undetermined.** A TLSIOException alone does not distinguish version, cipher, certificate, name or clock issues. | [Network notes](NOTES.md#L2768) |
| Importing modern roots fixed HTTPS | **Unsupported.** The record count increased, but the ISRG test failed. The failure alone also cannot identify which trust store the browser consulted. | [Certificate trials](HANDOFF.md#L40) |
| MiniTls completed TLS 1.2 on the Bold | **Built, device result unconfirmed.** The original note explicitly says untested. The later test exits on TLS 1.3 success, skipping 1.2. A desktop OpenSSL result establishes server compatibility at that time only. | [Original record](NOTES.md#L2783), [test selection](apps/tlstest/src/TlsTest.java#L38) |
| MiniTls13 exchanged data on the Bold | **Reported by the user.** This is the strongest device evidence. The test treats any nonempty reply as success. It does not check the expected HTTP status or body. | [Device report](NOTES.md#L2811), [success condition](apps/tlstest/src/TlsTest.java#L76) |
| NasBox demonstrated TLS WebDAV | **Overstated.** The documented directory listing went through an HTTP relay on port 5005. Port 5001 was a separate DSM test. A later summary conflates the two. | [Detailed test](NOTES.md#L2830), [later summary](NOTES.md#L3281) |
| The newer bbtls app proved TLS 1.2 | **Claim recorded, evidence incomplete.** The 47,324-byte COD exists. The test plan separates socket, handshake and GET. I found later success claims without a matching response, negotiated suite or server log. Preserve any original screen photo or log if available. | [Test plan](COORD.md#L4580), [claim](brief_opencode_route_b.md#L56), [test code](bbtls/src/bbtls/TlsTest.java#L50) |
| Stock browser, mail and media will all inherit one TLS change | **Unproven.** No per-client end-to-end result establishes a common provider or upgrade path. | [Java proposal](TLS12_ROADMAP.md), [native proposal](NOTES.md#L3250) |

## Where the system-wide plan went off course

The [roadmap](TLS12_ROADMAP.md#L8) assumes working privileged access and replacement signing. The [later project record](rules.md#L36) contradicts those assumptions. Treat the roadmap as historical. A built COD, a successful transfer, a running module, a negotiated session and a verified HTTPS response are five different results.

The Java and native investigations identify candidate TLS implementations. Finding TLS code in a firmware image does not establish that the web browser calls it. The [emulator tests](tls12/test_sha256.py#L192) cover SHA-256, HMAC and PRF calculations. Even a clean pass would leave the client handshake, record handling, server authentication and actual application path untested. A version field change alone cannot deliver TLS 1.2.

Keep firmware versions separate. [December 17](FINDINGS_2026-12-17.md#L3) discusses 7.1.0.1098. The [December 18 recovery report](CONCLUSIONS_2026-12-18.md#L8) identifies 7.1.0.342. Neither establishes the build used on December 4. Record the version displayed on the phone for every new run.

**I found no demonstrated unsigned, supported way to replace TLS for existing stock applications.** Keep that goal open as a separate feasibility question. A shared library benefits only apps built to use it. A proxy cannot be counted as native TLS support. I would pause firmware changes and retain the working stock baseline.

## How I would pursue system-wide TLS on this Bold

**Start with the unchanged browser and media player on Wi-Fi.** My first milestone would be a single supported device setting or provider change that lets both clients complete authenticated TLS 1.2 directly. Use a stock Java HTTPS request as a comparison. Save mail for a separate test because account setup and service availability can fail before TLS starts. This keeps the original goal intact even if a custom Java client succeeds first.

### 1. Resolve the conflicting architecture claims

The [December 5 notes](NOTES.md#L2910) say applications delegate TLS to modem SecSSL. The [December 13 handover](HANDOVER_OPENCODE.md#L7) says the browser, music and email all use Java `net_rim_crypto`. I would treat both as hypotheses. An application can use native cryptographic operations while Java controls protocol negotiation. The decisive question is which component chooses the TLS version and authenticates the server for each client.

#### What the published documentation settles

**The Java path has direct documentation for one protocol.** The [BlackBerry JDE 7.1 TLS10Connection reference](https://nikita36078.github.io/J2ME_Docs/docs/BlackBerry_API_7_1_0/net/rim/device/api/crypto/tls/tls10/TLS10Connection.html) links `Connector.open` with the `tls` scheme to `net.rim.device.api.crypto.tls.tls10.TLS10Connection`. It also describes layering TLS 1.0 over an existing transport. This independently corroborates the Java package identified in the roadmap. The API marks direct constructor access as signed. This is architectural evidence, with no assumption that an unsigned program can call that constructor. The entry does not map `https://`, WebKit, mail or media to a specific COD or describe which operations run in native code.

**Historical proxy TLS complicates older reports.** The [JDE 7.1 ConnectionFactory reference](https://nikita36078.github.io/J2ME_Docs/docs/BlackBerry_API_7_1_0/net/rim/device/api/io/transport/ConnectionFactory.html) distinguishes requiring an end-to-end session from preferring one and allowing Mobile Data Service proxy TLS under specified conditions. The [Bold 9900/9930 OS 7.1 User Guide, Browser security](https://device.report/m/8b7f93b7aea9ec25e14e6371200d2437fad69ba055aa5d7ab28b80524569d8c9.pdf#page=136) describes enterprise-server TLS and says browser security changes may affect other applications. Shared policy is plausible. That does not establish a shared handshake implementation. The listed SSL 3.0 and strength controls do not document a TLS 1.2 switch.

**The 9900 also has documented firmware cryptography.** [NIST certificate 1669](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/1669) lists the 9900 with OS 7.1. The accompanying [BlackBerry Cryptographic Kernel security policy, sections 2.1–2.4](https://csrc.nist.gov/csrc/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp1669.pdf) describes cryptographic functions and the module boundary. It does not identify Qualcomm SecSSL as the browser's TLS engine. I found no public source establishing the proposed browser-to-modem RPC path.

**Revised assessment.** Give the Java hypothesis priority for Java `tls://`. Leave direct browser HTTPS, media and mail unassigned. Neither blanket routing claim is established. The best discriminator would be an ordinary device diagnostic or simulator stack trace from the specific stock client showing which component performs its handshake. Record the build and transport with it. Treat simulator evidence separately from hardware.

Use the [baseline tests below](#first-establish-the-stock-baseline) with a small HTML page and an audio file already known to play locally. Give each request a different path on the same hostname. Run one client at a time and record timestamps because failed handshakes never send the HTTP path. Compare Java `tls://` and `https://` independently where available to unsigned code over direct Wi-Fi. Record the server handshake log and the phone's normal diagnostics together. A server log can show which client offers TLS 1.2. It cannot identify the internal library by itself.

#### Can Java change what other apps use?

The public 7.1 SDK makes a useful distinction between three different mechanisms.

| Mechanism | Documented scope | Implication for the Bold |
|---|---|---|
| [Connector](https://nikita36078.github.io/J2ME_Docs/docs/BlackBerry_API_7_1_0/javax/microedition/io/Connector.html) | The caller opens HTTPS over TLS and can specify a direct connection or an enterprise transport. | An app can use OS networking. This API does not establish that the stock browser uses the same class or let the caller replace TLS globally. |
| [ProtocolController](https://nikita36078.github.io/J2ME_Docs/docs/BlackBerry_API_7_1_0/net/rim/device/api/browser/field2/ProtocolController.html) | A controller belongs to a particular embedded BrowserField and can replace its HTTP and HTTPS handlers. | Promising for a custom browser experiment. The documented scope ends at that browser field. |
| [HttpFilterRegistry](https://nikita36078.github.io/J2ME_Docs/docs/BlackBerry_API_7_1_0/net/rim/device/api/io/http/HttpFilterRegistry.html) | The browser can consult Java filters registered for specific domain names. BlackBerry marks this API as requiring a signed application on hardware. | Evidence of Java integration with the browser, but no general TLS provider and no available unsigned deployment path through this API. |

**Mail needs a separate success criterion.** The [BlackBerry Internet Service 4.5.1 technical overview, page 27](https://forum.vodafone.de/vodafonede/attachments/vodafonede/ArchivAndereHersteller/19763/1/BlackBerry_Internet_Service-Feature_and_Technical_Overview-1339006565432-4.5.1-en.pdf#page=27) shows that in the polling workflow BIS retrieved mail from the provider and delivered it to the device. Upgrading handset TLS alone cannot restore that retired service. Only count a stock mail test if the phone itself initiates a direct connection to the test mail server.

**Conclusion for unsigned deployment.** I found no documented public API that lets a new unsigned COD supply TLS to the unchanged browser and media player. This question is separate from whether BlackBerry internally shared Java TLS code across those clients.

### 2. Look for an integration point before porting a TLS library

I would check these options in order, using the exact installed OS build and its matching public SDK documentation.

| Candidate | What would justify continuing |
|---|---|
| Existing device TLS settings | One reversible change enables TLS 1.2 in both unchanged clients. Restore the original setting and repeat to confirm the effect. Keep certificate checks enabled throughout. |
| Original vendor-signed OS release | Credible release evidence or a second handset demonstrates better native TLS support. Previously signed software can be evaluated without a new signing service. I found no verified 9900 release here that adds TLS 1.2. I would compare existing test results before considering any reinstall. |
| Public system-wide TLS provider interface | Documentation explicitly allows an unsigned application to supply TLS to existing clients, and an unchanged stock app demonstrably selects it. A factory used only by the calling app does not qualify. I have not established that such an interface exists on OS 7.1. |

The local `bbtls/build/os7/api/net_rim_api.jar` contains packaged COD modules and metadata. A search of its entry names alone cannot settle which public interfaces exist. Likewise, adding a CA, changing DNS, or passing HTTPS through an ordinary CONNECT tunnel leaves the client's TLS version unchanged.

### 3. Decide from the first two clients

- **Both already offer TLS 1.2.** Identify the first failing step for each. Check suite overlap, then certificate chain, device time and hostname. If the handshake succeeds, check the HTTP status, redirects and content format. A page rendering error after a successful GET is a separate browser issue.
- **Only one offers TLS 1.2.** Track the clients separately. Check whether a supported connection or transport setting accounts for the difference. Do not extrapolate browser success to streaming or mail.
- **Neither offers TLS 1.2.** If the three options above yield no supported route, record native system-wide TLS as blocked under the no-signing constraint. I would stop spending time on firmware changes at that point. A faster cipher implementation inside a standalone COD cannot make another application select it.
- **No connection reaches the test service.** Record the client as untested for TLS. Check whether the app can initiate a direct Wi-Fi request without a retired BlackBerry service before drawing any protocol conclusion.

### 4. Set a clear finish line

For each unchanged client, save evidence of a direct TLS 1.2 or newer session, the expected page, media playback or mail operation, and rejection of an invalid server identity without accepting a warning. Repeat after reboot. Test mail with a disposable account only after authentication checks pass. Record Wi-Fi and cellular coverage separately if both are available. Mark any unavailable service explicitly.

**I would report exactly which clients passed.** A browser plus media success would be a valuable first result. I would reserve a system-wide claim for a demonstrated shared OS mechanism with coverage across the intended stock clients. BbProxy and applications embedding MiniTls belong in a separate compatibility report.

## Code findings that affect real use

**Keep credentials, tokens and private files out of these prototypes.** The following issues matter even when the expected page appears.

1. **BbProxy silently retries in cleartext.** [BbProxy.java, lines 211–231](apps/bbproxy/src/BbProxy.java#L211) resends the headers and body over a raw connection after a TLS exception. Remove that retry first. Return an error and send no request. The app [rejects HTTPS CONNECT](apps/bbproxy/src/BbProxy.java#L258) and expects HTTP URLs. The [listener](apps/bbproxy/src/BbProxy.java#L93) specifies a port without an explicit loopback address. Local-only exposure and stock browser routing both need evidence. This is an HTTP fetch prototype.
2. **Both TLS 1.2 clients lack server authentication.** [MiniTls](apps/tlstest/src/MiniTls.java#L378) and [Tls12](bbtls/src/bbtls/Tls12.java#L159) extract the leaf RSA key without validating the chain and hostname. Both recognize the server Finished message by type without checking its expected value. See [MiniTls](apps/tlstest/src/MiniTls.java#L143) and [Tls12](bbtls/src/bbtls/Tls12.java#L207). Record MAC checks do not replace these steps.
3. **TLS 1.3 checks Finished but skips server identity.** [MiniTls13](apps/tlstest/src/MiniTls13.java#L89) hashes the certificate messages and verifies Finished. It does not validate the chain, hostname or CertificateVerify signature. The same issue applies to [NasBox](apps/nasbox/src/MiniTls13.java#L89) and BbProxy. A successful exchange cannot establish who answered.
4. **Randomness needs a platform decision.** [Tls12](bbtls/src/bbtls/Tls12.java#L174) generates the premaster secret from clock and memory values using a linear generator. [MiniTls](apps/tlstest/src/MiniTls.java#L50) seeds a digest generator with clock and free memory. [MiniTls13](apps/tlstest/src/MiniTls13.java#L53) uses SecureRandom with additional time and memory input. The [build](apps/tlstest/build.sh#L21) relocates Java compatibility classes. Verify the actual packaged entropy source on the phone before relying on it. If no suitable cryptographic randomness is available to an unsigned app, stop at a lab demo.
5. **NasBox retries too broadly.** [NasBox.java](apps/nasbox/src/NasBox.java#L842) catches any TLS 1.3 exception and tries the custom 1.2 client, then can send Basic credentials. Identity or integrity failures must end the request. Require authenticated HTTPS before sending credentials and use a library's version negotiation.
6. **Interoperability remains narrow.** MiniTls offers only RSA/AES-CBC/SHA-1 (0x002F). The separate bbtls client offers only RSA/AES-CBC/SHA-256 (0x003C). A TLS 1.2 server can legitimately support neither. The old MiniTls comment about missing SNI is stale. [The implementation sends it](apps/tlstest/src/MiniTls.java#L338). SNI selects a virtual host and does not validate its identity.

The protocol checks above follow [TLS 1.2 Finished](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4.9), [TLS 1.3 authentication](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4), [service identity](https://www.rfc-editor.org/rfc/rfc9525.html) and [current TLS deployment guidance](https://www.rfc-editor.org/rfc/rfc9325.html).

## Better route with no signing service

### First establish the stock baseline

Use a controlled server with a known DNS name, valid chain, ordinary HTTP/1.1 and a small public response containing a unique run ID. Keep TLS 1.2 and 1.3 tests separate. Verify the endpoint from a current client first. Use the same Wi-Fi network and confirm the Bold's clock.

| Independent run | What to record |
|---|---|
| Stock browser and stock Java HTTPS API, separately | Server-observed offered versions, SNI, suites, negotiated version or alert, and whether the HTTP request arrived |
| Unsigned raw TCP test | Connection outcome on this firmware and policy, independent of TLS |
| MiniTls and bbtls, forced 1.2 separately | Exact client, mutual suite availability, selected suite, status and matching run ID. Use an isolated compatibility fixture for legacy suites. Keep production settings unchanged. |
| MiniTls13, forced 1.3 | Same evidence, with no automatic fallback |
| Stock media and mail, separately | Use a compatible test resource or protocol-specific test service and synthetic data. Report untested clients individually. |

If the stock client offers only older versions, adding roots cannot fix that connection. If it negotiates 1.2 but fails during authentication, investigate the certificate chain, name and clock before considering any OS changes. Similar offers across apps are useful clues but cannot prove they share code.

### Then decide whether a secure unsigned client is feasible

Use [tlstest](apps/tlstest/src/TlsTest.java) as the test harness. Give each version its own explicit test and keep bbtls as a comparison. The NasBox and BbProxy MiniTls source pairs are byte-identical to each other, while tlstest has different copies. Consolidate only after the independent results are recorded.

Evaluate a maintained TLS protocol implementation against the actual CLDC compiler, preverification, unsigned runtime APIs, entropy source and heap limits. Bouncy Castle primitives already compiling does not establish that a complete maintained TLS library will run. I have not verified a drop-in port. Prefer TLS 1.2 with ECDHE and AES-GCM plus TLS 1.3 where feasible. Require chain and hostname verification, a maintainable trust store and correct handling of handshake messages split across records.

**Acceptance criteria** — a valid service returns the expected body. Wrong-host, expired and untrusted certificates all fail before application data is sent. A failed handshake never triggers plaintext. Record peak memory and repeat after a reboot. Only claim system-wide coverage when each unchanged stock client demonstrates the intended protocol directly.

## Reproducibility

These are SHA-256 hashes of the existing local artifacts, not proof of which build ran on the handset. Preserve them before rebuilding because build scripts recreate output directories.

| COD | SHA-256 |
|---|---|
| tlstest | `1a3c859031f83ba5caf4f0504e1b9a0d7658fe2b9800ffd63aef0f2549a18ef1` |
| bbtls | `913080a0d389944ed05888ae856941d51859245c9c0f5d02f1e800184a02a4db` |
| nasbox | `57675dae7a1d0ff5a61fb999f9d46e72fe44c704f926bbf25fbc14e39440d51d` |
| bbproxy | `22ce79af6bb5d34f8e97b5b476dc34686e228029444de23cd36cf0687c3a578e` |

For each run save the date, OS and platform versions, policy state, transport, app hash, endpoint, forced version, server result and phone result together. Redact personal data. A reproducible TLS 1.2 exchange from the Bold would resolve the biggest evidence gap in the current record.
