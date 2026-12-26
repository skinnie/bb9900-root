# maxStack/maxLocals bumps — 1098 (calibration + plan)

## Frame rule (build_v4.py, device-verified 342): the executing frame is the SOURCE (patched) method's,
not the cave host's. Bump the SOURCE method's maxStack/maxLocals in its routine header.

## Routine-header format (cod10.py, verified on 342 + 1098)
code_offset = co (method's first bytecode). flag1 = code[co-5] > 1.
  flag1=True  -> 9-byte header  <HHBBHB> ret,proto,w,attrs,nm,sm ; w=bc_len+2.
  flag1=False -> 14-byte header <HHHHHBBBB> nm,proto,ret,w(bc_len u16),attrs, B@co-4, B@co-3, B@co-2, B@co-1.
**maxStack is the byte at co-1 in BOTH header types.** maxLocals (14B) = byte at co-3.

## Calibration vs 342 device-verified (stock -> M1 post, from validate_m1.py)
  342 getKeyExchangeAlgorithm @0x70d5 flag1: co-1 0x16 -> 0x17 (+1)  [cave adds i2s+iipush: peak 3 vs stock 2]
  342 clientKeyExchange       @0x816c 14B : co-1 0x02 -> 0x03 (+1)
  (flag1 co-1 reads 0x16=22, not raw "2" -- it is a packed byte; the known-good op is the +1 delta, not a value.)

## 1098 bumps
  CERTAIN (stock byte identical to 342 stock 0x16 -> set 0x17):
    getKeyExchangeAlgorithm TLS @0x5f14 : co-1 = 0x5f13 : 0x16 -> 0x17
    getKeyExchangeAlgorithm SSL @0x13e0 : co-1 = 0x13df : 0x16 -> 0x17
  TO COMPUTE (need source-method co + cave peak-stack):
    serverKeyExchange @0x2460 (14B): co-1=0x245f stock maxStack=7; maxLocals(co-3)=? ; cave_ske peak <=7? -> maybe no bump.
    clientKeyExchange (cave_cke): find co; 342 needed +1 (2->3); cave_cke (DataBuffer+EC) peak TBD.
    clientHello (cave_ext): find co; 342 note "must bump clientHello maxStack/maxLocals"; cave_ext peak TBD.
    checkCipherSuite (cave_ccs): find co; ccs is a simple i2s loop -> likely no bump.

## BLOCKER for the remaining bumps: need a RELIABLE method enumerator.
cod10_1098.py parses verified methods correctly but over-generates garbage entries for mis-parsed classes
(garbled idents, absurd bc_len) -> container() lookups unreliable. Fix ident/gap alignment (or find the 3
source methods by decoding backward from their cave entry points 0x1f9a / 0x701c / 0x42cf to the preceding
valid header) before editing any maxStack byte. Do NOT edit from the current unreliable walk.

## RESOLVED (2026-12-26) — method starts found via class #1 table; cave peaks via cave_stack_1098.py
Cave peak operand-stack (entry 0, CFI clean, 0 errors): keyex=3, ske=8, cke=9, ext=2, ccs=2.
Cave max local slot: keyex=0, ske=4, cke=6(wide 3306/4906), ext=1, ccs=3.

Source method headers (class #1 method table; names garbled but ranges contain the exact entry offsets):
  clientHello        co=0x1d9d 14B maxStack(co-1=0x1d9c)=6  maxLocals(co-3=0x1d9a)=13
  serverKeyExchange  co=0x2460 14B maxStack(co-1=0x245f)=7  maxLocals(co-3=0x245d)=21
  clientKeyExchange  co=0x6fab 14B maxStack(co-1=0x6faa)=2  maxLocals(co-3=0x6fa8)=5
  checkCipherSuite   co=0x42ce 14B maxStack(co-1=0x42cd)=2  maxLocals(co-3=0x42cb)=4
  getKeyEx TLS       co=0x5f14 9B(flag1) maxStack(co-1=0x5f13)=0x16(packed)
  getKeyEx SSL       co=0x13e0 9B(flag1) maxStack(co-1=0x13df)=0x16(packed)

## FINAL BUMPS (5 size-neutral header bytes; all original-byte prechecks pass)
  0x5f13 0x16 -> 0x17   getKeyExchangeAlgorithm TLS maxStack (+1; peak 3)   [matches 342]
  0x13df 0x16 -> 0x17   getKeyExchangeAlgorithm SSL maxStack (+1; peak 3)   [matches 342]
  0x245f 0x07 -> 0x08   serverKeyExchange maxStack (7->8; cave_ske peak 8)
  0x6faa 0x02 -> 0x09   clientKeyExchange maxStack (2->9; cave_cke peak 9)
  0x6fa8 0x05 -> 0x07   clientKeyExchange maxLocals (5->7; cave_cke uses slot 6)
  clientHello: NO bump (ext peak 2<=6, slot1<=13).  checkCipherSuite: NO bump (ccs peak 2<=2, slot3<=4).
