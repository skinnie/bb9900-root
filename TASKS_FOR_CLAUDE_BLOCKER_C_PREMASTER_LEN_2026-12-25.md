# Claude blocker task C — Premaster length hardcode sites in 342 (2026-12-25)

Read-only/offline. Do not touch device/staging/logs; do not edit AGENT_SYNC.
Write `astra_out_js/CLAUDE_BLOCKER_C_PREMASTER_LEN.md`.

## Context

RSA key exchange uses 48-byte premaster secret. ECDH P-256 produces 32-byte premaster.
The TLS code has hardcoded `bipush 48` (opcode `0x24 0x30`) in multiple locations.

For ECDHE to work, these must be changed to use `_premasterSecret.length` dynamically,
or at minimum verified that they don't break with 32-byte premaster.

## Task

1. **Disassemble 342 SSLHandshakeProtocol** (class 29, code 0x8156-0x886e per layout_342.json):
   - Use `dis342.py` or similar to decode bytecode
   - Search for `bipush 48` (hex `24 30`) in the code range
   - Document each occurrence with context

2. **Check related classes**:
   - TLSPRF (class 30, code 0x886e-0x89db)
   - TLSP_hash (class 31, code 0x89db-0x8be3)
   - TLSRecordProtocol (class 32, code 0x8be3-0x8ce8)

3. **For each site, determine**:
   - Is it premaster length, master secret length, or something else?
   - Master secret is always 48 bytes (even with ECDHE) - these are OK
   - Only premaster sites need fixing

4. **Categorize sites**:
   - MUST FIX: premaster secret length assumptions
   - OK: master secret length (always 48)
   - OK: other uses of 48 (array sizes, etc.)

5. **For MUST FIX sites, propose patch**:
   - Replace `bipush 48` with `aload _premasterSecret; arraylength`
   - Or alternative if stack balance is tricky

## Deliverable

`astra_out_js/CLAUDE_BLOCKER_C_PREMASTER_LEN.md`:
- Table of all `bipush 48` sites in 342 TLS code
- Classification (premaster vs master vs other)
- Exact code offsets for MUST FIX sites
- Proposed patch bytes for each
- Stack balance considerations
