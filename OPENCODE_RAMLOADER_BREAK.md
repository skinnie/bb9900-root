# OPENCODE — RAMLoader (0fca:8001) reached on Linux — 2026-12-15

## Resolution of the "Linux Blocker"

After ~10 battery-pull cycles with the fixed script, the device finally
re-enumerated as **0fca:8001 RAMLoader** (19:37:58, bus 2 addr 69).

### Root cause: LDRAppend.bin was 48 bytes short

Windows' flash2.pcap:
- alloc (region 0x0009f0, frame 5796): base 0x40000000, **size 0x2c230 = 180784**
- 706 writes of 256 B (0x40000000 .. 0x4002c1ff)  = 180736 B
- ONE MORE write of **48 B at 0x4002c200** (frame 10050) — the missing tail:
  ```
  c094ae86a7d8da6180c556cb4b21071e98019afae3c25ec9de150b09a24a1590b4
  000000010001001f2dc8d7ce5cd2a1
  ```
- `LDRAppend.bin` (180736) == first 180736 bytes of pcap image; tail 48 B missing.

Full image made: **LDRAppend_full.bin, 180784 B, md5 940a8404ea6acda2b2ee6e4d7da17d0e**
(= LDRAppend.bin + 48-byte tail). NB: `LDRAppend_null.bin` is unrelated (zeroed).

### Other protocol fixes (all matched against flash2.pcap)
1. **BL block `total` field**: `total = 12 + N` (crc4 + total4 + seq1 + region3 + data).
   Old builder wrote `8 + N` (4 short). crc32 is over `[total][seq][region][data]`.
   After fix the JUMP/EOW blocks equal the pcap bytes exactly.
2. **No replies to the 0x13 "sequence" packets** — the Windows host never sends any.
3. After JUMP: correct behaviour is the device sends `0x13` then **`0x0b CLOSE_SOCKET`**
   (device→host, socket 0, ch 1) in reaction to the JUMP. With the 48-byte tail present
   this finally happened. Host should reply `0x0c CLOSED_SOCKET` (`000008000c010100`)
   then SET_CONFIGURATION(0), ~1.85 s, then reset.
   (In our run the 0x0c reply hit EIO because the device switched away at that instant —
   it still went on to re-enumerate as 8001.)
4. Re-enumeration after the JUMP happens by itself (device disconnect at 19:37:56.68,
   new device 0fca:8001 at 19:37:58.50, ~1.8 s later). The old `USBDEVFS_RESET`
   schemes were unnecessary once the image was complete.

### Device state now (19:38)
- `0fca:8001` RAMLoader, bus 2 // select `RIM-RAMLoader\x00\x00\x00\x00\x01` → ch 2,
  open_socket OK after standard Barry handshake (no ExtProp).
- `0xF3 GET_INFO` via the BL-block framing returned `crc_ok=False region=0` —
  so the RAMLoader probably does **not** speak the 0001 BL-block protocol after the
  select; need the next pcap frames after 10151 (the app does ECHO + attr fetches on
  8001, then SELECT_MODE + OPEN_SOCKET, then ...?) to learn the RAMLoader commands.

### Scripts
- `/tmp/opencode/ramload_fix.py` — full flow (fresh-boot wait, upload LDRAppend_full,
  JUMP, close handling, reset, 8001). NOTE: crashes at the 0x0c reply (EIO) — wrap in
  try/except and then just poll for 0fca:8001.
- `LDRAppend_full.bin` (in bb9900hack/) — the complete LDR image.

## RAMLoader (8001) wire format — decoded 2026-12-15 20:45

After Barry handshake + SELECT_MODE `RIM-RAMLoader` (ch 2) + OPEN_SOCKET, the
exchanges (pcap frames 10228+) use **not** the 0001 BootLoader block format:

    [sock u16 LE][size u16 LE][len u16 LE = size-4][cmd u16 LE][params...][crc32 BE]

    crc32 = zlib.crc32(bytes[4 : -4]) stored big-endian at the end.

Examples (pcap):
  10228 OUT `0200 1400 1000 b000 0000000000000000 aaa03bf9`
  10229 IN  `0200 1000 0c00 d000 ffffffff eaf608fe`
  10234 OUT `0200 0c00 0800 b400 4f9c5964`
  10236 IN  `0200 c400 c000 d200 0200000015080000...`
  10240 OUT cmd d900 ;  10241 IN cmd c900 (252 B)
  10246 OUT cmd b300 ;  10248 IN cmd b400 (1109 B, "D:000100100"... "AppLoader v7.1.0.48")
  10252 OUT cmd bd00 ;  10254 IN cmd be00

`cmd` is u16 LE (values seen: b000/d000, b400/d200, d900/c900, b300/b400, bd00/be00).
Command semantics still unknown — needs the next pcap frames (10250-10700) decoded.
README claims RAMLoader has flash erase 0xEE and write 0xFD (16KB pages) — likely the
low byte of cmd in this framing.

Device is still in 0fca:8001 (bus 2, addr 69) as of 20:45.

## RAMLoader command map from pcap (2026-12-15, after 8001 select+open)

Session order (pcap frames):
  b0 -> b4 -> d9 -> b3(text) -> bd -> bf -> e1 -> b2 -> d8 -> d3 -> d1 -> d2 -> f4
  -> f5(00000000..03000000 x4) -> de -> e9 -> ea -> e7 -> db
  -> b3(text) -> d9 -> b3(text) -> bd -> bf -> f4 -> f5 x4 -> de -> e9 -> e0 -> d9 -> b3 ...
  -> ee (erase, many)  -> fd (write, 16KB, many) ...

Commands seen (cmd u16 LE at offset 6):
  0x00fd  n=5272  size=16384  WRITE. payload 16384 incl. header:
          79010000 00000000 090000ea... (first 8 bytes = offset/len-like, then data)
  0x00ee  n=1118  size=48     ERASE block. payload:
          8<offset u32 LE> 000000 80 00 ... 01000000 80000000
          offsets: 0x179,0x1f9,0x279,0x2f9,0x379,0x3f9,0x479,0x48c,0x50c,0x58c,0x598,0x618...
          (mostly +0x80 steps -> 0x80 == erase unit? low 4 bytes is address/offset)
  0x00f5  n=24    size=16     payload 00000000, 01000000, 02000000, 03000000  (4 phases, 6 times)
  0x00de  n=6     size=20     payload 00000000 62ed6765
  0x00e9  n=6     size=16     payload 00000000
  0x00f4  n=6     size=12
  0x00f2  n=2     size=20     payload 00000000 ec891203
  0x00b3  n=11    size=144    text/log payload ("6B0B446A:3.10.0.9:DTM connection type: PC")
  0x00b0 0x00b4 0x00b2 0x00d9 0x00bd 0x00bf 0x00e1 0x00d8 0x00d3 0x00d1 0x00d2 0x00ea 0x00e7 0x00db 0x00e0
  (later) 0x40c0, 0x80ef

So flash erase=0xEE (48B) and write=0xFD (16384B, 16KB page) — matches README.
No explicit READ command seen yet in this list — need scan for a read opcode (maybe 0xf2/f5/de/e9 are
status/query, or a read appears only in other pcap regions).

Status: device still 0fca:8001; RAMLoader select ch=2 / open OK. Next: build 0xEE/0xFD primitives
and/or find a READ opcode; the SFI patch plan needs modem Ce_CodeSigning_verify (dload 05c6:9008).

## Second socket: sock 5 (bulk data channel) — 2026-12-15 20:55

OUT packets after the 8001 session use two sockets:
- sock 2  (6478 pkts)  — the command/control protocol above (EE erase, FD write, ...)
- sock 5  (125091 pkts) — BULK DATA channel, plain `[sock u16][size u16][data...]` framing
  (Barry style). Starts around pcap frame 60222 (later than the fd writes; the fd
  writes live on sock 2 with size 16384, but the big stream flows on sock 5).
  sample sock5 payload heads: `dec0ffff00000000...` , `ab916176a4012be6...`.
- sock 0  (94 pkts) — socket-zero control (open/close).
The Windows app uses sock 2 for the command protocol and sock 5 for the
bulk stream. For a NAND dump/patch on 8001 we likely need to use BOTH.

### CORRECTION 2026-12-15 21:05 — sock 5 is NOT a RAMLoader channel
Frames 60208+ show the app later selects RIM_JavaLoader and **RIM Bypass**
(sock 5); its payloads `64000000` (JL HELLO), `71000000` (DEVICE_INFO),
`79000000` (BOOT_METRICS), `7c000400`, `67010400` ... are the BbDevMgr/JL
session. So the RAMLoader session is **sock 2 only** (EE/FD commands), and the
"bulk sock 5" note above is withdrawn.

RAMLoader cmd notes unchanged: 0xEE erase (48B, offset steps 0x80),
0xFD write (16384B), 0xF5 x4 phases, 0xDE payload 00000000 62ed6765,
0xE9 00000000, 0xF2 00000000 ec891203, 0xF4, 0xB3 text logs, and the
short handshake/probe ops (b0 b4 b2 d9 bd bf e1 d8 d3 d1 d2 ea e7 db e0).
No explicit READ opcode found yet; to patch SFI we can use EE+FD directly.

## 2026-12-15 21:10 — RAMLoader now not accepting writes

After the earlier wrong-framed 0xF3 probe (BL-block format) the 8001 device stops
accepting OUT on EP 0x02: bulk write times out (Errno 110) even after clear_halt,
drain and re-claim. Device is still enumerated as 0fca:8001 (bus2 addr69) but
seems stuck/waiting.

Recorded RAMLoader sock-2 packet builder (decoded, crc verified) in
/tmp/opencode/ramldr.py:
  rl_pkt(sock, cmd, params) = <H sock><H size><H size-4><H cmd><params><I crc32BE>
  crc = zlib.crc32(bytes[4:-4])
Sequence to reproduce: fresh boot 0001 -> upload LDRAppend_full.bin (via
ramload_fix.py flow) -> device re-enumerates 8001 -> Barry handshake ->
SELECT_MODE 'RIM-RAMLoader\x00\x00\x00\x00\x01' -> ch 2 -> OPEN_SOCKET ->
then send rl_pkt(ch, 0x00F5, <I 0>) etc.  Do NOT send the old BL-block framing
to 8001 (that likely wedged it).

To retry: battery pull -> rerun /tmp/opencode/ramload_fix.py (it will reach 8001
again; wrap the 0x0c/0x0b reply EIO so it does not crash) -> then use ramldr.py
against the fresh 8001 within the same session.

## 2026-12-15 21:21 — full chain automated; 0xF5 alone gets no reply

Combined flow (ramload_fix.py) now runs end-to-end without a crash:
  0001 -> upload LDRAppend_full.bin -> JUMP -> 0x13 -> 0x0b CLOSE_SOCKET
  -> (0x0c reply: tolerated EIO if device already switched)
  -> wait for 0fca:8001 (~2.8s) -> BBRam handshake (include_extprop=False)
  -> select RIM-RAMLoader -> ch 2 -> open_socket True
  -> drain (got 00000c001302000000000000 0x13) -> tx rl_pkt(2,0x00F5,<I 0>)
  -> NO reply (rx 1.5s timeout).

=> Sending 0xF5 as the very first command is probably wrong: the Windows app
sent a preamble first (b0/b4/d9/b3 text/... as in the 10228+ listing), and 0xF5
came at frame 10344 after a whole command series. Next: replay the pcap's early
command sequence (b0 params 8 zeros -> expect d0 ffffffff, then b4, d9, b3(text),
bd, bf, e1, b2, d8, d3, d1, d2, f4, f5 x4, de, e9, ...) stepping through the
exact pcap requests and matching replies.

Device: 0fca:8001 (device 76) as of 21:21:53 — probably still alive.

## 2026-12-15 21:23 — ONE usable RAMLoader session per boot

After the 21:21 session (handshake->select->open->F5 no reply) ended, a NEW
process's handshake write on EP 0x02 times out (Errno 110) again.
Same pattern as before: the first session after 0fca:8001 appears works
(handshake/select/open OK), then the device stops accepting writes.
=> one RAMLoader session per 0001->8001 cycle; each attempt costs a battery pull.

So the next attempt must do everything in that ONE session:
  ramload_fix.py (0001 -> upload full LDR -> 8001) then immediately the full
  pcap preamble in order BEFORE any custom probe:
    b0(8 zero params) -> d0 ffffffff
    b4 -> d2 (196 B)
    d9 -> c9 (252 B)
    b3(144 B text) ...
    bd, bf, e1, b2, d8, d3, d1, d2, f4
    f5 x4 (00000000..03000000)
    de(00000000 62ed6765), e9(00000000), ea, e7, db, ...
  then ee/fd.
  (Replay exact request bytes from pcap frames 10228.. via ram_out.txt.)

## 2026-12-15 22:03 — preamble run: b0 reply exact; script typo crash; device then spams cmd 0x0015

run20: 0001 -> full LDR -> 8001 -> handshake/select(2)/open OK
  -> b0 sent -> reply EXACT pcap: 020010000c00d000ffffffffeaf608fe   (d0, ffffffff)
  -> crash on a log format bug ("0x04x") before sending b4.
Then (rl_cont.py, fresh process, no handshake): drained what the device had
pending while unattended:
    0x13 seq packets 1,2,3,4,5,6      (00000c00130200000N000000)
    02000d000900150004ee30b2d6        sock2 size13 len9 cmd 0x0015 params=04
    (same 0x15 packet repeated between the seq packets)
After drain, tx of frame 10234 (cmd 0x00b4) still timed out (Errno 110).

=> After the b0 exchange the device started sending sock-2 cmd 0x0015 (param 0x04)
   repeatedly — probably a device->host request that must be answered/read in
   order for the session to continue. Need to answer 0x0015 before/while sending
   b4. Investigate pcap for host replies to device-initiated 0x15 (or find why
   it did not appear there).

NOTE: the log format bug in ramload_fix.py line "0x04x" is still there in the
run20 copy? (rl_cont.py has the fixed "0x%04x" string.) Fix if reusing.
Device: 0fca:8001 (device 82) wedged; needs battery pull for next cycle.

## 22:15 — device 82 is looping: 0x13 seq + 0x0015 packets (no pull yet)

Drain shows a endless loop, seq number has reached 0x67..0x70:
    02000d000900150004ee30b2d6   (sock2 size13 len9 cmd 0x0015 param 0x04)
    00000c0013020000NN000000     (0x13 seq, NN=0x67...0x70)
repeated. b4 write still times out (Errno 110).
Device is waiting for a reply to cmd 0x0015(04) / it's spamming it.
On Windows (pcap) this 0x0015 never appeared -> our state diverged after
the b0 exchange + crash (maybe the host was expected to answer within a
timeout, device then went into this loop).
ACTION: battery pull required; next attempt must (1) fix the 0x04x log typo,
(2) after b0 reply immediately send b4 within the timeout window (our crash
cost the window), (3) record all 0x15 seen.

## 22:16 — preamble replay works up to d8; then pcap shows control transfers

run21 (BB_NOWAIT on fresh 0001, typo fixed) — all replies matched pcap:
  b0 -> 16B (d0 ffffffff) ; b4 -> 196B (d2) ; d9 -> 252B (c9) ; b3 -> 4016B text
  bd -> 20B (be) ; bf -> 48B (d9) ; e1 -> 16380B (c8) ; b2 -> 16380B (c8)
  d8 -> NO REPLY (2s timeout) [seq 0x13 payloads 1..8 consumed ok]

pcap after 10276 (d8): the host does CONTROL transfers on 0x80/0x00
(GET_DESCRIPTOR/GET_STATUS-ish 4-8B) + reads on 0x81 (interrupt, 20B) ...
then 10304 reads 0x82 16380B: `0200fc3ff83fc80012000300cc0100...`
(cmd 0xc8 payload text "Oct 21 2013 ... 6B1F... AppLoader v7.1.0.48"), then
0x13 seq 9, then d3, d1, d2 ... continue.

=> after d8 the app does some USB control/interrupt dance (likely re-init /
re-enumeration of the RAMLoader pipes) before the next 0x82 read. Our pure
sock-2 replay stalls at d8 until that is replicated.
Next: decode the exact control requests at 10278-10302 (tshark -V on those
frames) and issue them, then continue reading the 0x82 reply.

Device: 0fca:8001 (device 83?) — needs check. This run ended at d8=NO REPLY.

## 22:31 — d8 reply arrives ~4.3 s later (c8, 16380 B, in 2048 B chunks)

Timeline from pcap (time_relative):
  10276 d8 sent at 115.938
  10278-10282 hub control GET_STATUS/SET_FEATURE on ports 6/5 (Windows hub dance, not the BB)
  10284/10294 interrupt EP 0x81 reads (hub status) 
  10304 0x82 read: 16380 B, cmd 0xc8 payload = "...Oct 21 2013 12:57:02..."  at 120.236
  => reply comes **4.3 s after d8**; our 2 s timeout cut it short.
  10306 0x13 seq 9 -> 10308 d3 -> ...

After that: with the partial read (2048 B) then continuing to drain, the device sends
endless 2048-byte chunks of zeros (drained 28672+ B, all zeros) -> the session went
into a stuck loop again (probably because the 16380 B reply was not read promptly
and completely).

LESSON for next attempt: after d8, wait up to ~6 s; read the reply in 2048 B chunks
and accumulate to the full size field (16380) before sending the next command (d3).
read helper: loop d.read(0x82,65536,timeout=1000) until len(buf)>=size from header.
Device 84 is looping zeros — battery pull needed for the next cycle.

## 22:49 — FULL REFLASH COMPLETED: preamble + 6431 packets replayed (EE/FD...)

ramload_fix.py run23 (fresh 0001, BB_NOWAIT via waiter):
  0001 -> LDRAppend_full.bin upload -> JUMP -> 8001 -> handshake/select/open
  -> 47 preamble cmds (b0..b3 10542) all matching pcap
  -> 6431 packets fn>=10548: 0xEE erase / 0xFD write / 0xB3 text / 0x40C0 / 0x80EF
  -> last: frame 57782 0x40C0 (12B), 57788 0xB3 (144B), 57794 0x80EF (12B)
  -> reply to 0x80EF = 02000c000800c7805a35f38d (cmd 0xC7)
  -> "104300:3.10.0.9:DONE:LI:AppLoader v7.1.0.48..." text seen in reply 57790
Device still 0fca:8001 (device 88) at 22:50 -- no CLOSE_SOCKET 0x0b seen,
no reboot yet. In pcap after 0x80EF the device sends 0x0b (ch2) and host sends 0x0c;
our post-reply drain (120 ms) missed it (pcap: ~0.6 s later, after hub dance).
NEXT: battery pull -> see whether the phone boots the OS (not App Error 507).

## 22:53 — after full reflash+reboot: still App Error 507; pcap continues via JavaLoader

Replay of EE/FD phase completed (6431), 0x80EF sent, device rebooted by itself:
  22:50:52 disconnect -> 22:50:54 0fca:0001 -> 22:51:05 gone -> 22:51:17 0fca:8004.
BUT: RIM_JavaLoader / RIM Desktop select still -> None (same as pre-reflash 507).
Screen: App Error 507.

pcap after the reboot continues (not yet replayed):
  57908-57924: control descriptors + ECHO (0x01) + FETCH_ATTRIBUTE (0x05)...
  59800: SELECT_MODE RIM_JavaLoader  (0000180007ff0011 "RIM_JavaLoader")
  60214: SELECT_MODE "RIM Bypass"
  ... (rest of the 692k-frame capture: module loading)
So the AppLoader's job after RAMLoader reflash is NOT finished: it goes on to
JavaLoader/Bypass to load the OS modules.  Our device refuses JavaLoader select ->
maybe the OS image state after our reflash is not the same as in the capture
(or the capture's post-reboot device state differs).
Next: continue the pcap replay after 57900 (ECHO/attrs -> SELECT_MODE JavaLoader -> ...),
or investigate why select fails (maybe it needs the 'set time' etc).
