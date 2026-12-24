# VFS Path-Record Layout and Lookup Semantics

Static analysis of the live VFS mount path cache on stock chevka 7.1.0.342,
comparing two snapshots of the `media/mmc` record (pre-reboot stage 87,
post-reboot stage 120).

---

## 1. Record field semantics

Each path-cache node is a 48-byte (0x30) data payload preceded by a 36-byte
heap block header. The node base address (e.g. `0x60500464` for `media/mmc`)
is the start of the data payload, not the heap header.

### Heap block header (9 words, at node_base − 0x24)

| Offset from header | Size | Pre-reboot (S87) | Post-reboot (S120) | Semantics |
|---|---|---|---|---|
| −0x24 | 4 | `a591fcbe` | `a591fcbe` | End sentinel of previous allocation |
| −0x20 | 4 | `ab042783` | `ab042783` | Start sentinel (constant guard word) |
| −0x1c | 4 | `ffffffff` | `ffffffff` | Guard word (constant) |
| −0x18 | 4 | `00000000` | `00000000` | Guard / padding |
| −0x14 | 4 | `60500464` | `60500464` | Back-pointer to allocation start |
| −0x10 | 4 | `00000054` | `00000054` | Total allocation size (84 bytes) |
| −0x0c | 4 | `00000030` | `00000030` | Payload size (48 bytes) |
| −0x08 | 4 | `69e36d0b` | `981e9cf6` | Heap sequence / boot timestamp (volatile) |
| −0x04 | 4 | `0000000b` | `0000000b` | Object type ID (`0x0b` = path-cache node) |

### Node data payload (12 words, 48 bytes at node_base)

| Field | Offset | `media/mmc` pre (S87) | `media/mmc` post (S120) | `sys/media/mmc` pre | `sys/media/mmc` post | Semantics |
|---|---|---|---|---|---|---|
| flags | +0x00 | `0x00000002` | `0x00000003` | `0x00000002` | `0x00000002` | **Generation / modification counter.** Incremented by in-place edits (stage 90 rename bumped media/mmc 2→3). |
| refcnt | +0x04 | `0x0000001d` | `0x00000003` | `0x00000005` | `0x00000002` | **Open-reference count.** Active fd handles rooted through this mount path. 29 pre-reboot → 3 after fresh boot. |
| fwd | +0x08 | `0x6050032c` | `0x6050032c` | `0x6050046c` | `0x4be37558` | **Forward link** (next node in doubly linked list). |
| bwd | +0x0c | `0x605005ac` | `0x4be37550` | `0x605001f0` | `0x605001f0` | **Backward link** (prev node or list root sentinel). |
| caps | +0x10 | `0x00000010` | `0x00000010` | `0x00000010` | `0x00000010` | **Capability flags.** Constant `0x10` for FAT media mounts; likely `FS_CAP_READWRITE`. |
| hash | +0x14 | `0x0af43183` | `0x0af43183` | `0x01f641f3` | `0x01f641f3` | **ELF hash** of the path name string (standard SYSV algorithm, verified). |
| len | +0x18 | `0x00000009` | `0x00000009` | `0x0000000d` | `0x0000000d` | **Name length** in bytes, excluding NUL. `media/mmc` = 9, `sys/media/mmc` = 13. |
| name | +0x1c | `0x605004b8` | `0x605004b8` | `0x605005f8` | `0x605005f8` | **Name string pointer** → separate heap allocation with the NUL-terminated path. |
| mount | +0x20 | `0x605004ec` | `0x605004ec` | `0x60500630` | `0x60500630` | **Mount object pointer** → kernel mount structure (volume, FAT ops, fstype dispatch). |
| stat0 | +0x24 | `0x6b29b793` | `0x6b2a6d75` | — | — | **Mount state word.** Composite of mount timestamp and state flags; volatile across boots. |
| stat1 | +0x28 | `0x1ff2b600` | `0x3351d140` | — | — | **Mount sequence / timestamp.** Volatile across boots. |

### Name string allocation (separate heap block at the name pointer)

Header: type ID `0x15`, data size `0x0e` (14 bytes for the 10-byte "media/mmc\0"
plus alignment padding), total alloc `0x34` (52 bytes). The string is stored
inline at the allocation payload.

---

## 2. Why renaming worked before reboot but not after

### Pre-reboot success (stage 90)

Stage 90 performed an in-place data-only rename:

1. Wrote `tmp/mmc12` (9 bytes, same length as `media/mmc`) over the name
   string at `0x605004b8`.
2. Wrote the ELF hash `0x03644d02` over `+0x14` at `0x60500478`.
3. Opened `/tmp/mmc12` → succeeded (`fd=0x17`), proving the VFS lookup found
   the alias.
4. Restored original name and hash before returning.

This worked because all three fields the lookup checks — **hash**, **length**,
and **name string** — were consistent with the new path, and the doubly-linked
list pointers (`+0x08`, `+0x0c`) remained valid.

### Post-reboot failure mechanism

After a reboot, the VFS mount path cache is **rebuilt from scratch** during
kernel init. The in-memory modifications are lost because:

1. **Path strings are firmware-sourced.** The VFS init table at payload offset
   `0x300c100` contains the canonical mount paths. At boot, the kernel
   allocates fresh heap blocks, copies these strings, and computes fresh hashes.

2. **List links are re-threaded.** The doubly-linked list (`+0x08`/`+0x0c`)
   is rebuilt in a different order each boot. Observed: `media/mmc +0x0c`
   changed from `0x605005ac` → `0x4be37550`; `sys/media/mmc +0x08` changed
   from `0x6050046c` → `0x4be37558`. Node base addresses (`0x60500464`,
   `0x605005a4`) remain stable because deterministic heap allocation order is
   preserved, but the list insertion order varies with mount completion timing.

3. **Generation counter and refcount reset.** `+0x00` and `+0x04` reset to
   boot-time values (low single digits), confirming the nodes are freshly
   initialized.

4. **All writes are RAM-only.** KGSL shared-memory writes modify kernel RAM.
   No write-through to NAND occurs because these path records live in a
   volatile heap, not in NvStore or any persistent backing.

**The bug in stages 121–122 is unrelated to reboot.** Those stages stalled
because `doRead()` output addresses used bare low values (`0xa400` etc.)
instead of `(DBUF+0xa400)>>>0`, causing KGSL writes to invalid kernel
addresses. Stage 123 fixes this.

**Conclusion:** An in-place rename of the VFS path record is a valid
**ephemeral** alias technique (proven in stages 90–117), but it cannot
survive a reboot because the entire path cache is rebuilt from firmware data.

---

## 3. Lookup mechanism: linear list with hash comparison

### Evidence for doubly-linked linear list (not hash table, not tree)

1. **Single list root.** Only one root pointer exists: `0x4be37558`. A hash
   table would need an array of bucket pointers; a tree would need left/right
   child pointers (not prev/next).

2. **Two link pointers per node.** `+0x08` (forward) and `+0x0c` (backward)
   form a standard doubly-linked list. No child pointers or bucket chain
   pointers are present.

3. **Small node count.** The VFS namespace has ~15–20 mount entries (from the
   init table at payload `0x300c100` plus system-internal mounts). A hash
   table is unnecessary for this scale.

4. **ELF hash used for fast comparison.** The hash at `+0x14` enables a
   three-step lookup:
   - Compute `elf_hash(query_path)`.
   - Walk the list from root; for each node, compare hash first (fast reject).
   - On hash match, compare length, then `memcmp` the name string.

5. **Link changes across boots** are consistent with insertion-order
   variation, not rehashing or tree rebalancing.

### Inferred lookup algorithm

```
vfs_path_lookup(path):
    h = elf_hash(path)
    n = strlen(path)
    node = list_root->fwd           // +0x08 from root sentinel
    while node != list_root:
        if node->hash == h          // +0x14
           && node->len == n        // +0x18
           && memcmp(*(node->name), path, n) == 0:  // +0x1c → string
            return node->mount      // +0x20
        node = node->fwd            // +0x08
    return NULL  // → errno -1 on open()
```

### Fields that must be consistent for a successful alias

| Field | Must match? | Notes |
|---|---|---|
| `+0x14` hash | Yes | First comparison in the fast path |
| `+0x18` length | Yes | Second comparison; prevents false hash collisions |
| `+0x1c` name ptr → string | Yes | Final definitive byte-for-byte comparison |
| `+0x08`/`+0x0c` links | Must be valid | List walk depends on them; corrupted links crash the kernel |
| `+0x20` mount ptr | No change needed | The mount object stays the same; only the path name is aliased |
| `+0x00` generation | Not checked | Informational only |
| `+0x04` refcount | Not checked | Incremented after successful open, not read during lookup |

---

## 4. Alternative paths to the mmc1 mount (0x605004ec / volume 0x4af170d0)

### Method A: Ephemeral name alias (proven, recommended)

Technique proven in stages 90–117, used in stage 123:

1. Write `tmp/mmc12` and hash `0x03644d02` over `media/mmc`'s name and hash.
2. Open `/tmp/mmc12` → returns the mmc1 root fd.
3. Restore original name and hash immediately.
4. Use the fd for reads/writes/readdir before closing.

**Advantages:** Fully reversible, proven safe, no link manipulation needed.
**Limitation:** Ephemeral; must re-alias each time the browser session starts.

### Method B: Direct mount-object fd fabrication (untested, more risk)

If a kernel-internal `open_by_mount()` or equivalent can be called from
kernel-mode shellcode:

1. Obtain the mount object at `0x605004ec`.
2. Call the mount's open handler (from the FAT ops table at `0x4be2c144`)
   with the root inode / directory entry.
3. Install the resulting fd into the browser process's fd table.

**Advantages:** No name mutation needed; would work even if the path record
were absent.
**Risk:** Requires calling kernel-internal functions with correct arguments;
incorrect invocation could corrupt kernel state.

### Method C: List insertion of a permanent alias node (untested, highest risk)

Allocate a new path-cache node in kernel heap with a permanent alias name
(e.g. `tmp/store`) pointing to `0x605004ec`, and insert it into the doubly
linked list.

**Advantages:** Persistent within a session (until reboot); other processes
could use the alias.
**Risk:** Requires heap allocation from kernel context; list insertion must
update both forward and backward links atomically to avoid races with
concurrent path lookups. Partial insertion corrupts the list.

### Recommendation

**Method A** is the proven, safe approach. For the current stage of work
(verifying persistence and storage access), it is sufficient. Methods B and C
should only be considered if Method A becomes inadequate (e.g., need concurrent
access from multiple processes or the alias overhead per request is a problem).

---

## Appendix A: ELF hash verification

```
elf_hash("media/mmc")     = 0x0af43183  ✓ matches live dump at +0x14
elf_hash("sys/media/mmc") = 0x01f641f3  ✓ matches live dump at +0x14
elf_hash("tmp/mmc12")     = 0x03644d02  ✓ matches alias patch value
elf_hash("tmp/mmc13")     = 0x03644d03  (computed, for sys/media/mmc alias)
```

Standard SYSV/ELF hash algorithm:
```
h = 0
for each byte c in name:
    h = ((h << 4) + c) & 0xFFFFFFFF
    g = h & 0xF0000000
    if g:
        h ^= g >> 24
    h &= ~g
return h
```

## Appendix B: Observed field changes across reboot

### `media/mmc` node (`0x60500464`)

| Field | Pre-reboot (S87) | Post-reboot (S120) | Interpretation |
|---|---|---|---|
| `+0x00` | `0x02` | `0x03` | Generation incremented by stage 90's in-place rename |
| `+0x04` | `0x1d` (29) | `0x03` | Open refcount: many processes pre-reboot, few after fresh boot |
| `+0x08` | `0x6050032c` | `0x6050032c` | Forward link: same (coincidence of insertion order) |
| `+0x0c` | `0x605005ac` | `0x4be37550` | Backward link: re-threaded to near list root sentinel |
| `+0x24` | `0x6b29b793` | `0x6b2a6d75` | Mount state: volatile |
| `+0x28` | `0x1ff2b600` | `0x3351d140` | Mount timestamp: volatile |

### `sys/media/mmc` node (`0x605005a4`)

| Field | Pre-reboot (S87) | Post-reboot (S120) | Interpretation |
|---|---|---|---|
| `+0x04` | `0x05` | `0x02` | Open refcount: fewer after fresh boot |
| `+0x08` | `0x6050046c` | `0x4be37558` | Forward link: re-threaded to list root |
| `+0x0c` | `0x605001f0` | `0x605001f0` | Backward link: same (coincidence) |

## Appendix C: Related data structures

| Structure | Address | Notes |
|---|---|---|
| List root sentinel | `0x4be37558` | Kernel BSS, populated at boot |
| media/mmc mount obj | `0x605004ec` | Volume, FAT ops, fstype dispatch |
| sys/media/mmc mount obj | `0x60500630` | (also for mmc1 via /sys/ prefix path) |
| Volume object (mmc1) | `0x4af170d0` | Underlying card volume |
| FAT ops table | `0x4be2c144` | Function pointers for FAT filesystem operations |
| Device table | `0x4be2bd54` | 15 device entries |
| FS-type dispatch | `0x4be08448` | Per-fstype handler table |
| VFS init table | payload `0x300c100` | Firmware mount registration (boot source) |
