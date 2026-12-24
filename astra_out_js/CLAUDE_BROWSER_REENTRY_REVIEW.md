# Browser Homepage / Bookmark — Record Layout Review

Offline static analysis of the BB 9900 (stock chevka 7.1.0.342 / OSBL
5.1.0.276) browser configuration storage and startup behavior. Sources:
`databases.txt`, `chevka_extract/chevka_payload.bin` (SFI at VA
0x40000000), `bb9900_root.py` (Desktop DB protocol helpers).

---

## 1. Browser Configuration Storage

### Physical location

Browser configuration is stored in the **BlackBerry Desktop database
system**, not in VFS files or NVS. The relevant databases (from
`databases.txt`):

| DB ID | Name | Records | Purpose |
|-------|------|---------|---------|
| 0x13 | Browser Bookmarks | 1 | Saved bookmarks |
| 0x14 | Browser Cache | 1 | Cache metadata |
| 0x15 | Browser Channels | 0 | RSS/channel subscriptions |
| 0x16 | Browser Folders | 2 | Bookmark folder hierarchy |
| 0x17 | Browser Messages | 0 | Browser notifications |
| 0x18 | Browser Options | 1 | Homepage, config, preferences |
| 0x19 | Browser Push Options | 1 | WAP Push settings |
| 0x2e | External Bookmarks | 0 | Externally provisioned bookmarks |
| 0x6e | Service Book | 1 | Browser service configuration |

The Desktop database is a **flash-resident persistent store** managed by
the JVM/OS. It is not a VFS file (no `file:///store/...` path). Access is
through:
1. The USB **Desktop protocol** (`RIM Desktop` channel) — read/write
2. The JVM **PersistentStore** API — requires RRT signature
3. Native database functions (kernel-level) — address analysis below

No firmware string references a VFS path for browser options. The
`BrowserConfig` string at `0x4DD4EEE8` appears adjacent to database name
metadata, confirming DB-backed storage.

### Browser Options record format (DB 0x18)

The record format is a **serialized Java object** (BlackBerry PersistentStore
format). Based on firmware string analysis:

**Key field identifiers found in firmware:**
- `DefaultURL` at `0x4D4C54EF`, `0x4E06CF96`, `0x4FC1632F` — appears in
  COD class/field metadata tables (net_rim_bb_browser module)
- `homepage` at `0x4E4336C0` — in an HTML/XML attribute context
- `home_page` keywords at `0x48CE0F06` — in a search index:
  `change,home_page,start,page,browser` (help system keyword mapping)

The `DefaultURL` field is a **Java String field** in the browser options
class. Its serialized form in the PersistentStore record uses BlackBerry's
proprietary object serialization:

```
[object header: type ID + field count]
...
[field: DefaultURL]
  [field tag/type marker]
  [u16 string length]
  [UTF-16BE encoded URL bytes]
...
```

**Without a live record dump** (via `bb9900_root.py desktop --db 0x18`),
the exact byte offsets cannot be determined. The record is a single
serialized object with multiple fields (homepage URL, rendering mode,
JavaScript enabled, cookie policy, etc.).

**Encoding:** Java Strings on BlackBerry are **UTF-16BE** with a 16-bit
length prefix. The URL field contains the full homepage URL.

**Checksums:** PersistentStore records include a **CRC or hash** in the
database state table entry (the `uid` field returned by
`desktop_get_state_table`). Modifying the record content without updating
this value may cause the JVM to reject or discard the record.

### Does the browser auto-load the homepage?

Based on firmware string analysis:

1. The `net_rim_bb_browser_daemon` module is a **signed auto-start module**
   (it appears in startup tier lists and has RRT/BBR/RIM signatures in
   the stock firmware).

2. The browser daemon starts at boot but does **not** open a page
   automatically. It registers as a service handler (content types,
   URL protocols) and waits for invocation.

3. The homepage is loaded when:
   - The user taps the Browser icon (manual launch)
   - A URL is opened from another app (email link, WAP Push, etc.)
   - A `BrowserSession` is created by another signed module

4. No evidence of automatic homepage navigation at boot was found.
   The daemon's startup role is service registration, not page loading.

### Local file:// URLs as homepage

The firmware contains references to `file:///store/...` and
`file:///system/...` URL schemes (at `0x460BA278`, `0x490CCAD0`, etc.).
The browser's URL handler (`openURL` at `0x4E30ACF0`) processes
`file://`, `http://`, `https://`, and `socket://` schemes.

A `file:///store/...` URL is likely accepted as a homepage value, as the
browser already uses this scheme for local resources. However, without a
live test, this is unconfirmed.

---

## 2. Desktop Protocol Database Access

### Read API (implemented in bb9900_root.py)

| Operation | Command byte | Parameters | Notes |
|-----------|-------------|------------|-------|
| GetStateTable | 0x53 | db_id (u16 LE) | Returns record index entries |
| GetRecord | 0x46 | db_id (u16 LE), index (u16 LE) | Returns raw record |
| GetCount | 0x4E | db_id (u16 LE) | Returns record count |
| LoadCommandTable | 0x4C | (init) | Discovers available commands |

### Write API (not yet implemented)

The Desktop protocol supports record writes. Standard BlackBerry Desktop
protocol commands include:

| Likely command | Byte | Parameters | Purpose |
|---------------|------|------------|---------|
| SetRecord | 0x44 or 0x47 | db_id, index, record_data | Update a record |
| AddRecord | 0x42 or 0x48 | db_id, record_data | Insert new record |
| DeleteRecord | 0x43 or 0x49 | db_id, index | Remove a record |
| ClearDatabase | 0x45 | db_id | Wipe all records |

The exact command bytes need confirmation from the LoadCommandTable
response (command 0x4C returns a table mapping names to command bytes).

### Write sequence for homepage modification

1. **Read current record:** `desktop_get_record(0x18, 0)` — get the
   existing Browser Options serialized object
2. **Locate DefaultURL field:** Parse the serialized record to find the
   URL string field (search for the UTF-16BE encoded current URL)
3. **Modify URL bytes:** Replace the URL string in-place (if same length)
   or rebuild the serialized record (if different length)
4. **Write back:** Send the modified record via the write command
5. **Verify:** Re-read and confirm the change

**Backup:** Save the original record bytes before any modification.
**Restore:** Write back the saved original record.

---

## 3. Device-Side Database API (Native)

### JVM PersistentStore

The `PersistentStore` and `PersistentObject` classes (found at
`0x4DF00B98`) are the JVM-level database API. These require the RRT
signature (`secureIndex = 4`, blocked for unsigned modules by the linker).

### Native database layer

The firmware string `MN: setRecordParameters(%d,%d)=%d` at `0x4023ECF8`
is in the **ManagedNative media** layer, not a general database API. It
handles media player record/session state.

No general-purpose native ARM database read/write API equivalent to the
NVS API (`0x4024a310`/`0x4024abb4`) was identified in the firmware for
the Desktop database system. The database is managed entirely by the JVM
runtime, with native support only through the USB Desktop protocol layer.

### Alternative: Service Book modification

The Service Book (DB 0x6e, 1 record) contains the `BrowserConfig` service
record (confirmed in firmware XML at `0x47FAE4A3`). The service book
defines the browser's connection parameters and default service endpoint.
Modifying the service book's URL field could redirect browser traffic, but:
- Service Book records use the same PersistentStore serialization
- The service book is managed by the carrier/BIS infrastructure
- Record format includes cryptographic integrity fields

---

## 4. WAP Push and STK Launch Paths

### WAP Push (DB 0x19, 0x82)

WAP Push messages can direct the browser to open a URL. The browser's
push handler (`WAP Push Messages` DB 0x82, `Browser Push Options`
DB 0x19) processes incoming WAP Push SI/SL messages.

A WAP Push SL (Service Loading) message contains a URL that the browser
opens automatically. However, delivering a WAP Push requires either:
- An SMS gateway (network-dependent)
- A modified service book entry

### SIM Toolkit Launch Browser

The firmware includes a SIM Toolkit (STK) `LAUNCH BROWSER` proactive
command handler (`gstk_launch_browser` at `0x406E3043`). This is a
standard GSM 11.14 command where the SIM card can instruct the device to
open a URL in the browser.

This is a SIM-card-level command, not accessible from the device OS.

---

## 5. Summary

| Path | Feasibility | Requirements |
|------|-------------|-------------|
| USB Desktop write to DB 0x18 | **Medium** | USB connection, write command discovery |
| Native ARM database API | **Not found** | No suitable function identified |
| Service Book modification | **Low** | Serialization format + integrity fields |
| WAP Push injection | **Low** | SMS gateway or service book modification |
| Local file:// homepage | **Unknown** | Needs live test of file:// in DefaultURL |
| SIM Toolkit | **N/A** | Requires SIM card modification |

The most viable path is **USB Desktop protocol write** to DB 0x18. This
requires: (a) discovering the exact write command byte from the command
table, (b) dumping and parsing the current Browser Options record,
(c) locating the DefaultURL field in the serialized object, and
(d) writing the modified record back. The backup/restore path is
straightforward (save and replay the original record bytes).
