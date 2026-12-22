# Diagnostic read command — capture framing only

Source is the Task 2 description in ASTRA6_OFFLOAD_2026-12-19.md. These observations are transcribed from the supplied notes and have not been independently verified in LDRAppend_full.bin. The brief identifies the dispatcher at VA 0x400112CC–0x400114F8 and the shared handler at 0x40001EF4.

|Event|Reported application fields|
|---|---|
|E4 response|Length value 0x30 followed by 48 opaque bytes. Within the body, [0x00,0x10) and [0x10,0x30) are the two reported portions.|
|E5 request|Two u32 fields, address and size, in that order.|
|E9 response to E5|u32 size followed by encoded data. Preserve the bytes as captured.|

Offsets within the E4 body exclude outer framing. The brief does not specify the width of the E4 length prefix or independently establish byte order for these messages. Keep the recorded length and actual byte count separately when checking truncated captures.

This note covers framing only. It omits protected-read recovery, internal cryptographic state and access-control analysis. No conclusion about recoverability follows from the reported field lengths.
