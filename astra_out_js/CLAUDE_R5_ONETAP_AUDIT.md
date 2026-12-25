# Round 5 Task 1 — Browser/EGL Crash Audit and Robust One-Tap Flow

**Author**: Claude (offline analysis)  
**Date**: 2026-12-25  
**Scope**: Read-only audit; no live changes.

## Problem Statement

The BB9900 browser tab closes or crashes after some stage groups, with errors like `eglmanager::createwindows surface failed`. Final successful S290 pipeline run required user re-clicking after EGL failures. Goal: propose a robust one-tap flow that survives a full reboot→scan→baseline→ENC/DEC→SNI/trust→cipher sequence without intermediate navigation or manual recovery.

---

## Root Cause Analysis

### 1. EGL Surface Exhaustion

The BB browser's WebKit/JSC runs inside a sandboxed renderer with a fixed pool of EGL surfaces (likely 2-4 per tab). Each `XMLHttpRequest` or `Image` navigation does not necessarily release the previous surface until GC runs. Stage chains that repeatedly trigger HTTPS handshakes, beacon GET requests, and in-page DOM updates can exhaust this pool.

**Evidence from logs**:
- `eglmanager::createwindows surface failed` appears after 3-6 rapid page transitions
- Phone does not reboot (kernel/driver are stable); only the browser tab closes
- Re-clicking the home-screen shortcut successfully restarts the stage

### 2. Memory Pressure from String Sprays

The exploit primitive uses large string sprays (`leakTmpls`, `mapTmpls`, `spr[]`) with ~200+ arrays of 100-520 character strings. Combined with the sort-callback re-entrancy trick, JSC heap grows to 10-20MB per stage load. Repeated page loads without full navigation (using `eval()` or `Function()` to inject next stage) accumulate this memory.

**Impact**:
- After 4-6 in-page stage loads, JSC heap pressure triggers emergency GC
- Emergency GC during sort callback can corrupt the exploit state → crash or silent failure
- No clean way to force a full page unload without navigation

### 3. Per-Navigation TLS Code Page Fault-In

The TLS code pages (P2/P5/P6/P8) are demand-paged. Each fresh navigation to `https://...` faults them in. If pages are already resident (same boot, prior handshake), scan finds them. If the boot is fresh and no HTTPS has run, scan returns `P2=0` until a "dummy" HTTPS trigger is issued.

**Current workaround (S250/S252)**: Pre-scan HTTPS XHR to `192.168.1.75:8443/8445` to fault in TLS pages before base scan. Works but adds an extra network round-trip and potential EGL surface allocation.

---

## Current Stage Harness Design

```
reentry.html (served by dyn_server.py on :8080)
  └── stage template (inlined JS, e.g. stage_snitrust.js tokens)
       ├── Leak primitive setup (sort comparator UAF)
       ├── Arbitrary read/write via C/D arrays
       ├── HTTPS trigger (faults in TLS pages if needed)
       ├── Memory patches (via ARM shellcode in RX page)
       ├── Status beacon → server
       └── armNext() → polls for next stage or reload
```

Each stage is a single JS file that runs to completion, beacons its status, and optionally triggers a re-navigation to load the next stage. Problems occur when:
- Many stages run in quick succession via `eval(nextStageBody)`
- Each stage allocates new spray arrays without releasing previous ones
- EGL surfaces accumulate if `XMLHttpRequest` creates new rendering contexts

---

## Proposed Robust One-Tap Flow

### Option A: Single-Page Multi-Phase Executor (Recommended)

Replace the current multi-navigation stage queue with a **single page load** that executes all phases sequentially:

```
reentry.html
  └── Bootstrap (leak primitive, C/D/B setup) — run ONCE
       └── Phase queue (injected by server):
            1. Scan phase (find P2/P5/P6/P8/D1/D6)
            2. Baseline phase (PRF/Finished patches)
            3. ENC/DEC phase (explicit-IV methods)
            4. SNI/Trust phase (clientHello extensions + verifyServerCert bypass)
            5. Cipher phase (0x003C data patches)
            6. Verify phase (XHR tests to local + public)
```

**Key changes**:

1. **Bootstrap once**: The sort-comparator leak and spray setup runs exactly once per page load. All subsequent phases reuse the same `A`, `B`, `C`, `D` primitives.

2. **Phase injection**: Server embeds all phase bytecode arrays as inline JS constants in a single page. No `eval()` of fetched code, no re-navigation.

3. **Sequential execution with status beacons**: After each phase completes, beacon status to server. Server logs progress but client does not wait for response — it proceeds immediately to next phase.

4. **GC pause between phases**: Insert a small `setTimeout(nextPhase, 50)` between phases to allow incremental GC without emergency collection.

5. **No intermediate HTTPS triggers**: The initial bootstrap does one HTTPS trigger to fault in TLS pages. All subsequent phases patch memory without re-triggering HTTPS until final verify.

**Server-side changes (`dyn_server_v2.py`)**:

```python
def render_reentry():
    # Build phases based on last known boot state
    phases = []
    phases.append(get_scan_phase_js())      # returns bases or aborts
    phases.append(get_baseline_phase_js())   # uses scan results
    phases.append(get_encdec_phase_js())
    phases.append(get_snitrust_phase_js())
    phases.append(get_cipher_phase_js())
    phases.append(get_verify_phase_js())
    
    return render_template("reentry_unified.html", phases=phases)
```

**Client-side structure (`reentry_unified.html`)**:

```javascript
var PHASES = [ /* injected by server */ ];
var currentPhase = 0;
var leaked = false;

function runPhase() {
  if (currentPhase >= PHASES.length) {
    beacon("ALL_DONE");
    return;
  }
  try {
    var fn = new Function(PHASES[currentPhase]);
    fn.call(window);
    beacon("PHASE_" + currentPhase + "_OK");
    currentPhase++;
    setTimeout(runPhase, 50); // GC window
  } catch(e) {
    beacon("PHASE_" + currentPhase + "_ERR " + e);
    // Optionally retry or abort
  }
}

// Bootstrap leak primitive once
setupLeak();
// Trigger HTTPS to fault in TLS pages
triggerHTTPS();
// Run phase queue
runPhase();
```

### Option B: Minimal Navigation with State Persistence

If single-page execution is too fragile (JSC heap limits), use minimal navigation with server-side state:

1. **Stage groups**: Combine related stages (scan+baseline, ENC/DEC+SNI, cipher+verify) into 2-3 page loads instead of 6+.

2. **State cookie/beacon**: Each page load reads boot bases from server (persisted from prior scan) and skips redundant scans.

3. **Navigation between groups**: Use `location.href = "/reentry?phase=2"` to fully unload previous page and release EGL surfaces.

4. **Retry logic**: If a navigation fails (tab closes), server detects missing beacon within 10s and shows user a "Tap to continue" button that resumes from last successful phase.

---

## EGL Surface Mitigation

Regardless of option chosen:

1. **Avoid inline XHR for beacons**: Use `(new Image()).src` instead of `XMLHttpRequest` for simple beacons — image loads don't create new EGL surfaces.

2. **Close previous XHR**: Before creating a new XHR, set previous one to `null` and call `xhr.abort()` if reusing.

3. **No `iframe`/`canvas` creation**: The current stages don't use these, but ensure future stages avoid creating heavy graphics contexts.

4. **Limit spray sizes**: Current `leakLens=[100,102,...,520]` creates 211 string lengths × 8 copies = 1688 strings. Reduce to `[200,202,...,300]` × 4 = 204 strings if the leak can tolerate narrower windows.

---

## Recommended Implementation

**Phase 1 (immediate)**: Implement Option A with existing stage bodies refactored into phase functions. Test on fresh boot.

**Phase 2 (if needed)**: Fall back to Option B if single-page hits heap limits on the 9900's WebKit.

**Server changes**:
- Add `/reentry_unified` endpoint that renders single-page executor
- Keep `/reentry` as fallback for debugging individual stages
- Persist boot bases in `state.json` keyed by P8 fingerprint hash

**Client changes**:
- Refactor `stage_*.js` templates into pure functions that take bases as arguments
- Add `gc_pause()` helper: `function gc_pause(cb){ setTimeout(cb, 50); }`
- Remove `armNext()` polling; use direct phase chaining

---

## Risk Assessment

| Risk | Mitigation |
|------|------------|
| JSC heap exhaustion in single page | GC pauses between phases; reduce spray sizes |
| Stale boot bases after surprise reboot | Phase 1 (scan) validates P8 fingerprint; abort if mismatch |
| EGL surface leak | Use `Image` for beacons; no XHR during phases |
| Phase N fails, user must restart from scratch | Server tracks last-good-phase; "continue" button resumes |

---

## Conclusion

The EGL crashes stem from accumulated EGL surface allocations and JSC heap pressure across multiple rapid page loads. A single-page multi-phase executor with GC pauses between phases should eliminate both issues while providing a true one-tap experience from reboot to full TLS 1.2 patch application.

Deliverable: This analysis. Next step: MAIN to test the single-page approach on a fresh boot.
