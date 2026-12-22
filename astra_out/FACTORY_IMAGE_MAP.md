# Factory package image map

Source `/tmp/opencode/mfi_payload.bin`, 53,668,808 bytes. All positions are file offsets with exclusive ends. The map combines exact byte landmarks with coarse 1 MiB sampling. Mixed regions can contain both instructions and data.

|Position or range|Observation|
|---|---|
|0x0–0xC|02 00 00 00 / 0C FB AD 02 / CA 01 00 05. By analogy with the other wrappers the last four bytes encode 5.0.0.458. This is a binary interpretation.|
|0xC–0x38|ARM vector area. The first instruction 09 00 00 EA branches to file position 0x38.|
|0x38–0x68|Startup instruction sample begins D3 00 A0 E3 00 F0 21 E1 E0 D0 9F E5.|
|0x16B, 0x17C, 0x188, 0x194|Iec_agent, Jul 14 2011, 20:41:15, RIM BlackBerry Device|
|0x1441D5–0x168241|Repeated near-16 KiB zero runs with short intervening records.|
|0x1AB432|OKL OKL4, Open Kernel Labs, Apr 25 2011 14:33:54, gcc 3.4.4|
|0x400000–0x1200000|Mixed data with dense islands of diagnostic text. The 0x700000–0x800000 bin has 6,288 printable ASCII runs of at least ten bytes. Component Services 1.5.0.14 at 0xE40582.|
|0x1200000–0x1700000|Sparse text and substantial zero fill. No ten-byte printable runs in the first MiB.|
|0x1700000–0x2800000|Mixed region. Another build stamp at 0x1BB4428 reads Jul 14 2011; 20:30:15; %s.|
|0x2800000–0x2A00000|Dense strings, 8,218 then 23,096 runs per MiB. Example at 0x290001C contains MMI_CMD_RESUME.|
|0x2ADFB18–0x2ADFB40|FF fill begins exactly at ARM origin plus wrapper length. The word at 0x324 is 0x42ADFAFC, consistent with ARM base + length − 0x10.|
|0x2ADFB40, 0x2ADFB44|LE 1 followed by MFI-40572-025 and NUL.|
|0x2AE000C–0x332EBC8|Additional data through EOF. Long constant-byte spans include [0x30FAE88,0x316FE88) and [0x3239E88,0x327FE88).|

## Header comparison

|Field|Factory|342|1098|
|---|---|---|---|
|Zeros from 0x290 up to|0x2BC|0x2A0|0x2A8|
|Version and proposed A–C group|No visible group|0x2A0–0x2C0|0x2A8–0x2C8|
|Next paired fields|0x2BC 01009B00|0x2C0 1F009C00|0x2C8 33009C00|
|Next eight bytes|0x2C0 01000100 01FF0005|0x2C4 01000100 04230105|0x2CC 01000100 04230105|
|Shared sequence 04000300 0000000A 02000000 32020000|0x2C8|0x2CC|0x2D4|

The factory paired fields occur four bytes earlier than 342 despite identical ARM origins. Align on the shared sequence when comparing this part of the header. The factory file gives no evidence for applying the two retail parser profiles here.
