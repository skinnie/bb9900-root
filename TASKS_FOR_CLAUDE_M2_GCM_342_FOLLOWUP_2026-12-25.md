# Follow-up — M2 AES-GCM (342) ground-truth implementation spec

Continue from `astra_out_js/CLAUDE_M2_GCM_342_DESIGN.md` / `/tmp/opencode/claude_m2/`.  
Main has not integrated M2 yet. The first pass is only a design sketch; the items below are still required before staging. Do **not** edit live `/tmp/opencode/web`, `/tmp/opencode/patch_image.py`, or touch the phone.

## Ground-truth corrections already established by Main on 342

- `crypto10` module tokens are **not** sequential crypto-module names. Token `0x04` = `net_rim_crypto`; token `0x0e` = `net_rim_crypto-2`; token `0x05` is **not** validated as `net_rim_crypto-1` (it is used by existing helper calls such as `08 05 41 50 71`). Derive the real module token/classref access path for `net_rim_crypto-1` from `crypto10`'s module-ref/classref tables; say exactly what data/classref entries are needed if it is absent.
- Verified 342 class ordinals:
  - `net_rim_crypto`: `AESCryptoToken #0`, `AESKey #1`, `SoftwareAESCryptoToken #61`
  - `net_rim_crypto-1`: `AESDecryptorEngine #2`, `AESEncryptorEngine #3`
- Actual 342 routine addresses in those classes are in the extracted modules; do not use 1098 routine values. Parse exact constructor overloads/signatures, virtual slot indices, and method extents for:
  - `AESKey.<init>(byte[])` (choose exact overload among `0x397/0x3a9/0x3de/0x3f6/0x431/0x46d/0x487`)
  - `AESEncryptorEngine.<init>(AESKey)` and `encrypt(byte[],int,byte[],int)`
  - any token/system class needed to allocate/use them safely

## Required follow-up deliverables

Append/update `astra_out_js/CLAUDE_M2_GCM_342_DESIGN.md` (or write `CLAUDE_M2_GCM_342_IMPL.md`) with:

1. **Exact 342 call bytecode proof**
   - Show real 342 call sites (or full derived operands) for creating `AESKey`, creating `AESEncryptorEngine`, and calling `encrypt`; include exact `new_lib`/`invokespecial_lib`/`invokevirtual_short`/`invokevirtual` bytes and how the operand indices/slots were derived.
   - Confirm whether new module/classref entries are required in `net_rim_crypto-10` data; give offsets/format/free space.

2. **Exact 342 record-layer + key-schedule patch sites**
   - Identify actual 342 code offsets and fields for:
     - `getConnectionState` / `SSLConnectionState` AEAD marker or cipher mode (what field/slot distinguishes GCM/AEAD?)
     - key expansion sizes: no MAC key, 16-byte AES key, 4-byte implicit IV; where 4-byte implicit salt is produced/stored
     - `SSLBlockEncryptor` / `SSLBlockDecryptor` or record protocol write/read path to switch to GCM framing
     - sequence-number increment and record header/version/type/length handling
   - Give exact nonce (`implicit_IV || explicit_nonce`) and AAD (`seq(8)||type(1)||ver(2)||len(2)`) handling; tag verification; explicit nonce emission/consumption; record length adjustment.
   - No TBD on core flow.

3. **Complete assembled bytecode**
   - Full BBVM bytes for GHASH/CTR/GCM encrypt/decrypt and any helpers, with exact maxStack/maxLocals updates, branch targets, stack-map considerations, and cave placement.
   - Confirm cave page(s) and whether new scan markers/tokens are needed; keep any ARM stub ≤360 instructions and never use `DBUF+0x11000` execution.
   - Include a real builder script (`/tmp/opencode/claude_m2/m2_assemble.py` or similar) and patch table with original bytes/prechecks/replacements.

4. **Offline validation**
   - NIST SP 800-38D AES-128-GCM test vectors for encrypt/decrypt incl. non-empty AAD and multi-block data; not only GHASH.
   - Bytecode stack/control verification for all new routines and instruction-count check.
   - If feasible, a synthetic record encrypt→decrypt roundtrip using the same nonce/AAD/tag layout.

5. **Risk/kill criteria**
   - Explicitly flag any unresolved dependency on M1 behavior or missing primitive; state if record-layer rewrite is too large/unsafe for this runtime budget.

Save scratch under `/tmp/opencode/claude_m2/`; append a concise AGENT_SYNC note under `## CLAUDE -> MAIN` with lock `/tmp/opencode/agent_sync.lock`.
