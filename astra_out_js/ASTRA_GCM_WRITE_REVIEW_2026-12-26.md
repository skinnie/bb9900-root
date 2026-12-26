# 342 V8 TLS 1.2 GCM writer review — 2026-12-26

**First suspect is shared encryptor setup before the splice.** Both captures stop after CCS. They do not prove entry into the writer or identify an exception. The synthetic 16-byte Finished case passes from the splice onward. A separate large-record tag error is reproducible.

Reviewed local `claude_m2/code_candidate_v8.bin`, SHA-256 `82f71c632ede09d8abc0c3b996565cb55740838d96ce4c6a1985612ff695dd2e`, matching the V8 manifest. Offsets refer to this file unless specified. No live image comparison.

## Ranked explanations for the silent close

1. **Engine IV setup.** In `SSLRecordProtocol.write` (0x5d15), after argument/output checks and state slots 9 and 13, 0x5d56 unconditionally calls `generateEncryptor` (0x63a7). The null engine returns a plain wrapper. A non-null engine from slot 31 takes 0x63bc, fetches the IV via slot 30, then calls engine slot 4 with that IV at 0x63c3. This is consistent with `AESEncryptorEngine.setIV` (crypto-1 class 3, 0x068f), which delegates to the token at 0x0695. A four-byte salt reaching this operation is suspect. The delegate's acceptance and actual runtime dispatch remain unverified.
2. **Remaining block-stream setup.** 0x63c8 fetches IV data, 0x63ca passes it to field 26, and 0x63d5/0x63dc construct wrappers around the engine and stream. A null IV or incompatible wrapper could fail here. Field 26 is distinct from wire output field 24. Local 7 receives the wrapper but GCM never uses it. No IV-size guard precedes these operations. The optional callback at 0x5df5 also precedes the splice.
3. **State installation or runtime calls.** Check the contract of `updateWriteConnectionState` (0x23cf, branch at 0x23ef) with slots 12/31/30. A missing engine can pass the plain-wrapper path and fail at CTR. A missing IV, wrong dispatch or failure during Finished construction also remains possible. An incorrect tag alone would normally still produce a transmitted record.

Suggested change for review only — separate GCM from wrapper creation before 0x5d56 while preserving common sequence/AAD construction, the existing CBC path and the plain path. No binary patch proposed without runtime dispatch and frame verification.

## Writer and oracle

0x5d76–0x5de5 builds the sequence, type, version and plaintext length in local 9. 0x5df9 transfers to 0x5493. Non-GCM restores locals 2, 3 and 9 on the stack and resumes at 0x5dfd. GCM starts at 0x54a3. Local 26 is the highest used within 28 slots. The test checks the declared stack bounds including the writer limit of eight.

CTR (0x2790) starts at salt || sequence || BE32(2). GHASH (0x510c) covers 13 AAD bytes padded to 16, padded ciphertext and the bit lengths 104 and 8×n. The tag loop XORs the result with AES(J0). Output at 0x5402 changes the header length only after authentication. Field 24 calls at 0x5453 and 0x545e emit five header bytes then sequence || ciphertext || 16-byte tag. For 16 bytes the header is `16 03 03 00 28`.

Run `python3 -B astra_out_js/astra_gcm_review/check_writer.py` from the repository root. The helper starts at 0x5df9 with synthetic state, AAD and offset 2. It interprets V8 writer, CTR and GHASH bytes, adds stream capture in memory and raises the VM step budget. State access and AES block encryption are mocked. The comparison uses cryptography AESGCM. This excludes setup, verifier behavior and actual stream dispatch.
