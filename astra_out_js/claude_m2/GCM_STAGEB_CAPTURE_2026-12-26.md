# Stage B GCM handshake capture — 2026-12-26 22:26 UTC

## Result
Phone run `R2218182` with active Stage-B priority `{C02F,C02B,C027,C023}`:
- Stage A V8 code all applied (`S292_STATUS magic=5343414e st=600d0001`).
- CBC fallback probes `8464`/`8465`: `S290_EC_RSA_XHR_OK`, `S290_EC_ECDSA_XHR_OK`.
- GCM probes `8466`/`8467`: `S290_GCM_*_XHR_ERR NETWORK_ERR 101`.

## Raw TLS capture (proxy 8468->8466, 8469->8467)
For both ECDHE-RSA-GCM and ECDHE-ECDSA-GCM:
1. ClientHello offers `C02F C02B C027 C023 0038 0035 0005 ...`.
2. ServerHello selects `C02F` / `C02B` (TLS 1.2).
3. Server sends Certificate + ServerKeyExchange + ServerHelloDone; client accepts the flight.
4. Client sends ClientKeyExchange (record len 70, EC point) — accepted.
5. Client sends ChangeCipherSpec (`14 03 03 00 01 01`).
6. Client sends **no Finished record** and closes the TCP connection silently (no TLS alert).
   Server Python SSL logs `SSLZeroReturnError` on both ports.

Successful CBC comparison (proxy 8464->9464) shows client sends CKE + CCS + encrypted Finished
record (length 0x50) immediately after. Therefore failure is in the first client record write
after CCS change, i.e. the GCM write/seal path (or setup executed just before it), not in
ClientHello/key exchange/record read path.

## Immediate suspects
- GCM `write` handler at `0x5493`/`0x5402` (or live write setup before it: `generateEncryptor`
  with 4-byte implicit IV / raw AES engine).
- Exception/NPE/array bounds in handler before any bytes are written (no TLS alert emitted;
  socket closes).
