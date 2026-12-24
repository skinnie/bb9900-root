# SNI (server_name) notes — 342 `net_rim_crypto-10` (optional task)

## Where the ClientHello is built
`net.rim.device.api.crypto.tls.ssl30.SSLHandshakeProtocol.clientHello`
(class 17 in the 342 module). The TLS10 stack inherits it; `TLSHandshakeProtocol`
overrides version/finished behaviour but not ClientHello assembly.

## Key obstacle: the stock ClientHello emits **no extensions at all**
In both 1098 and 342 the `clientHello` body writes the classic
`version ‖ random ‖ session_id ‖ cipher_suites ‖ compression` and then stops —
there is no trailing `extensions` length field, no `renegotiation_info`, and no
`server_name`. (`TLS_EMPTY_RENEGOTIATION_INFO_SCSV` appears only as a data
string at data `0x1be0`; it is advertised, if at all, as an SCSV cipher value,
not as an extension record.)

Adding SNI therefore means **appending a whole extensions block** to the
ClientHello:

```
uint16 extensions_length
  uint16 ext_type   = 0x0000 (server_name)
  uint16 ext_len
    uint16 server_name_list_len
      uint8  name_type = 0x00 (host_name)
      uint16 host_len
      opaque host[host_len]
```

plus (for a 1.2 ClientHello a server is likely to require)
`signature_algorithms` (`0x000d`) and probably `renegotiation_info` (`0xff01`).

## Why this is NOT an in-place byte patch
The constraints of this task ("do not change file sizes or shift offsets")
cannot be met for SNI:

- It is **new bytecode** (build a `DataBuffer`, read the target host string,
  `write()` the length-prefixed records, back-patch the two record/handshake
  length fields). That grows the `clientHello` routine, which shifts every
  later routine's code offset and invalidates the routine/class-code/field
  fixup tables and stackmaps — a recompile-and-relink, not a patch.
- The host name is not available as a constant; it must come from the
  connection URL/host already held by the handshake/record object, so the new
  code needs the right field + `getBytes` call and a fresh memberref/classref
  fixup entry.

## Realistic approaches (second pass, out of scope for the size-preserving patch)
1. **Code cave / free space.** There is no large run of unused code bytes in
   the module (the sections are tightly packed; the only "slack" created here is
   the 9 NOPs at `0x8937`, far too small). Appending a new routine body means
   growing the code section and rebuilding fixups with the coddec
   writer — feasible but a build-tool job, not a binary poke.
2. **Grow the module properly.** Use the coddec `Codfile` writer (the same path
   `cod_editor.append_identifier` relies on for data growth) to: add the host
   field access, emit the extension-writing bytecode, append any new
   memberref/classref, and let the writer renumber offsets/fixups. This is the
   clean route and also lets you add `signature_algorithms`.
3. **Server-side stopgap.** Many TLS-1.2 servers still answer a correct
   no-SNI ClientHello with their default certificate; if the target host serves
   its default cert on the default vhost, the TLS-1.2 patch in
   `TLS342_PATCH_PLAN.md` may already complete a handshake without SNI. Validate
   this first — it may make SNI unnecessary for the immediate goal.

## Recommendation
Land and wire-test the TLS 1.2 patch first (it is size-preserving and
verifiable). Treat SNI + `signature_algorithms` as a separate, size-growing
change built with the coddec writer, not as a byte patch. No SNI bytes were
added in this pass.
