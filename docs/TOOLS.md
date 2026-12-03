# Tool reference / 工具手册

[Documentation](README.md) · [Getting started](GETTING_STARTED.md)

This reference covers the **36 visible workspaces in the current source tree** (1.0.0 shipped 35). The catalog in [`src/config/app.ts`](../src/config/app.ts), individual workspace guards and analyzer limitations are authoritative. Browser memory and file structure can impose additional constraints. A successful parse is not an authenticity or attribution conclusion.

Use the sidebar search by name, ID or capability. Website routes use canonical slugs where defined and tool IDs otherwise. Offline links use `/#<id>`. Historical Image/Binary aliases resolve to their owning workspace.

Open **Analysis coverage** on a structured workspace result to inspect its sources, available byte measurements, limitations and findings flagged for review. The summary JSON contains this information and the structured findings, indicators and artifacts. PCAP reports the bytes consumed before an incomplete packet or block, and retains the successfully decoded records.

## Evidence and analysis / 检材分析

| Workspace / ID | Input and purpose | Interpretation boundary |
| --- | --- | --- |
| Image / 图片 · `image` | Common images, TIFF, HEIC/HEIF/AVIF and image-like bytes; preview, EXIF, container checks, PNG CRC, QR, channels, hidden/trailing data and repair attempts | Current input limit 64 MiB; pixel guard 50 MP; automatic restoration only up to 8 MiB. Preview decode does not alter original analysis bytes. EXIF is declared metadata. |
| Binary / 二进制 · `binary` | Bounded arbitrary files; identification, Hex, executable structure, strings/IOC, entropy, YARA and embedded objects | Expensive pages execute on demand. Signatures and heuristic extents are leads, not proof that every carved object is complete. |
| Firmware / 固件 · `firmware` | Firmware images; chunked signatures/entropy, architecture hints, filesystem structures, extraction and manifest | Classic ZIP boundary detection locates end records across scan chunks and validates the corresponding directory. Truncated ZIP local headers appear as leads. Recursive expansion and object hashing have separate budgets. Large sources may receive top-level streaming analysis only. |
| Disk / 磁盘镜像 · `disk` | Raw disk/partition images; MBR/GPT, bounded EBR logical-partition traversal, GPT header/entry-array CRC checks and read-only backup-table fallback, FAT root entries and supported FAT/NTFS/exFAT/EXT/ISO9660 metadata | Logical volumes are checked only within their declared extended partition; malformed/cyclic EBR links are reported. GPT entry arrays over 16 MiB are outside the validation budget. Filesystem probes read small ranges. FAT32 root listings follow the active FAT's cluster chain and validate long names against their short entries. The browser lists up to 4,096 root entries and reads at most 4 MiB or 4,096 clusters of FAT32 directory data. Listings affected by damage, truncation, or those limits are marked partial in the interface and JSON. A validated backup table can supply the partition map. FAT previews cover the root directory and are read-only. |
| SQLite / 数据库 · `sqlite` | SQLite and related WAL/SHM; tables, SQL, forensic pages, recovery candidates and export | Recovery can be heuristic or incomplete. Historical WAL, unknown rowids and missing overflow material retain limitations. Editing/export requires deliberate user action. |
| Registry / 注册表 · `registry` | Windows registry hive data; key/value inspection and structured findings | Supported hive structures and available bytes limit coverage; not every Windows artifact has a registry interpretation. |
| Plist · `plist` | XML/binary property lists | Decoded values are application-declared data; malformed or unsupported structures may be rejected. |
| Browser artifacts / 浏览器痕迹 · `browserartifacts` | Supported browser databases/artifacts; history and related records | Database availability, supported schema and encryption affect results. The tool does not bypass an unavailable system key store. |
| EVTX / 事件日志 · `evtx` | Windows event logs; BinXML records, filtering and supported Sigma checks | Corrupt/missing chunks and unsupported rule semantics limit coverage; absence of a hit is not proof of no event. |
| Office/PDF / 文档 · `documentforensics` | Supported PDF and Office structures, metadata, links and attachments | Container/structural triage, not full document rendering or malware detonation. Encrypted or unsupported features remain limited. |
| Android · `android` | Manifest/APK, permissions, signatures; optional `.idsig`; explicit re-signing | Parsing, verification and re-signing are separate. Re-signing creates a new identity, not the original developer's signature. |
| Email / 邮件 · `email` | EML/MSG, MIME headers/body/attachments and exports | Header/authentication fields are claims in the message. HTML preview is constrained and may differ from a mail client. |
| Archive / 压缩包 · `archive` | List classic ZIP, TAR, CPIO and Gzip-wrapped archives. Search paths, verify and save individual entries. | Classic ZIP uses range reads and lists up to 2,000 entries from the first 16 MiB of its directory. ZIP64 and password-protected entries cannot be extracted. Preview and download use a 64 MiB per-entry limit. ZIP extraction checks size and CRC-32. |
| Windows artifacts / 系统痕迹 · `windows` | LNK local and network path fields, SCCA and MAM Prefetch run histories and file metrics, Zone.Identifier and registry exports, NTFS MFT and USN v2/v3 records | LNK strings are bounded by their declared sections. USN v3 IDs use all 16 bytes in stored order. Damaged, truncated, and capped results retain readable records and report partial coverage. MAM Prefetch expands locally up to 32 MiB and file metrics list up to 4,096 paths. Offsets in expanded data are labeled separately from source file offsets. |
| Memory triage / 内存初筛 · `memory` | Reads supported Minidump streams and module names by file offset. Finds PE header candidates in raw dumps. Results support search and paging. | PE signature scanning covers the first 512 MiB and retains up to 2,048 candidates. Minidump metadata is read independently of that scan and reports file-boundary and preview limits. |
| Bulk scanner / 批量扫描 · `bulk` | Streams large files in a worker, extracts indicators and paths, and exports all matches or filtered results with source byte ranges | Scans single-byte text and both UTF-16 alignments. Ambiguous UTF-16 matches include both possible ranges. JSON uses an exclusive `endOffset`. The preview keeps the first 10,000 matches in source order and reports the covered prefix. Patterns accept bounded values up to 2,048 characters. |
| IOC · `ioc` | Text/log indicators and related normalized values | Extraction is syntactic and contextual, not a reputation or threat-intelligence verdict. |
| Lookup / 归属地 · `lookup` | IPv4 and IPv6, phone prefixes, Chinese ID-shaped values, card/BIN and validation rules | Results describe static data and rule checks. Batches over 5,000 require splitting. |
| PCAP · `pcap` | PCAP/PCAPNG frame index and original-byte inspection, TCP streams, HTTP/DNS and visible TLS handshake metadata | Auto uses the frame index for captures larger than 128 MiB or above 20,000 frames. The index scans records in blocks and supports frame-number jumps. Session reassembly and protocol summaries cover the first 20,000 packets of captures up to 128 MiB, including PCAPNG simple and obsolete packet blocks. Packet totals include frames without timestamps. The traffic chart uses frames with timestamps. Original-frame inspection uses the source file. TLS inspection covers visible handshake metadata. |

In the frame inspector, press Tab to enter the byte grid and use the arrow keys to move between bytes. Enter or Space selects the matching field. Home and End move within a row. Ctrl or Command with Home or End moves to the first or last displayed byte. The inspector can display up to 2,048 bytes from a captured frame.

The frame inspector and protocol summary share the Ethernet, VLAN and IP header offsets. ARP address fields use the lengths declared in that packet. UDP data ends at its declared datagram length. IP fragments are listed as frames and their captured data remains available in the inspector.

TCP stream offsets start at the first payload sequence indicated by a captured SYN. For a capture that starts midstream, offsets start at the earliest captured payload in that direction. The stream view marks missing bytes between observed segments and at the boundaries indicated by captured SYN or FIN packets. Raw export saves the contiguous captured bytes in the selected direction.

The TCP text view groups contiguous bytes by direction and decodes UTF-8 across packet boundaries. Hex view shows individual packet bytes with their original offsets. Search operates on the displayed payload, and Enter or Shift+Enter selects the next or previous match. Copy and Save text use the visible preview, which covers up to 1 MiB of payload.

Filter the TCP stream list by address or port. The selected row, preview, and export all refer to a visible result on the current page. A direction selection applies to its stream. On narrow screens each row shows both endpoints, packet count, directional byte counts, and capture gaps without horizontal scrolling. Follow a stream from a conversation, a packet, or an HTTP or TLS result to open its page. A filter that excludes the target clears when you follow it.

Use Go to frame in the packet list or capture index to find a frame by number. DNS and TLS packet links, HTTP details, and the Files list link to the source frame. In protocol analysis the jump opens the correct page in the current sort order, expands the frame inspector, and keeps filters that include the target.

Captured DNS over UDP or TCP on port 53 appears in the same protocol list. DNS records show transport, query or response, transaction ID, response code, and up to 32 answer records per message. TCP messages may span frames, and the two frame links identify the beginning and end. Parsing stops at a missing TCP byte range or an incomplete message in that direction.

Select an endpoint in the protocol results, overview, conversation list, TCP streams, or packet details to view its related packets in either direction. An address with a port selects that socket. An address by itself covers all its ports. Use Clear endpoint filter to return to the packet list without that filter.

TLS analysis assembles consecutive bytes within each TCP direction. The packet number and time in the TLS JSON identify the frame containing the start of the handshake message.

HTTP details show captured body length and the declared length when it differs. The Files view offers downloads for bodies whose HTTP boundaries are confirmed by Content-Length, the end of chunked transfer coding, or a captured TCP FIN matching the end of a close-delimited response. Headers and body previews remain available when a capture ends early. The text export from the HTTP detail is a preview. HTTP analysis processes each continuous TCP byte range independently.

## Text, network utilities and transforms / 文本与转换

| Workspace / ID | Purpose | Boundary |
| --- | --- | --- |
| Codec / 编码解码 · `codec` | Numeric byte formats, Base encodings, text escapes, classical ciphers, zero-width text and Unicode inspection | Quick Decode accepts up to 8 KiB and searches paths up to three levels. Inspect Text reports code points and locations without changing the input. Manual byte decoders accept a charset or export the original bytes. |
| Chinese conversion / 简繁转换 · `chinese` | Dedicated sidebar workspace; offline OpenCC in both directions, regional variants, file import/export and shortcuts | Input/file conversion is bounded at 2 MiB; UTF-8 file import. Names and ambiguous forms require review. |
| Cryptography / 密码算法 · `crypto` | Supported digests, HMAC and symmetric operations | Correct algorithm, mode, key/IV and input representation are the user's responsibility. |
| Hash / 哈希 · `hash` | Text/file digests, identification, and SHA256SUM or BSD checksum lists | SHA3-512 follows FIPS 202. Earlier workspace digests from the legacy implementation are labeled Keccak-512. Named checksums use case-sensitive paths, and a basename must identify one selected file. A matching digest compares bytes under the selected algorithm. |
| JWT · `jwt` | Decode/edit supported token structures and signing/verification operations | Decoding a payload is not verifying trust in its issuer. |
| Password / 口令 · `password` | Generation, strength utilities and supported bcrypt operations | Local heuristics are not proof of resistance to a particular attack. Secure generation needs browser randomness. |
| SQL · `sql` | SQL formatting and supported text analysis | Formatting does not execute a database query or establish query safety. |
| JSON · `json` | Format, minify and inspect JSON and JSONL with original number spellings, member order and duplicate keys preserved | Duplicate object members are flagged and retain separate source ranges. Filtered path exports keep those ranges and exact scalar values. The path index previews the first 5,000 values. The input limit is 16 MiB of UTF-8, the formatting limit is 32 Mi UTF-16 code units, and larger formatted results can use Minify or JSONL. |
| Regex / 正则 · `regex` | JavaScript regular expressions, capture ranges, source navigation, filtered match export and replacement | The `g` flag controls global matching and replacement. Unmatched captures remain distinct from empty strings. Capture previews and the match index are bounded, and source ranges use UTF-16 offsets. Replacement output is limited to 16 Mi UTF-16 code units. |
| Timestamp / 时间戳 · `timestamp` | Convert epoch/date values and extract dates from text. Pick the interpretation used by the conversion CSV. | Conversion output has millisecond precision and preserves the original input. ISO date-only values use UTC. Zoned values use the supplied offset. Dates with time but without an offset use the device time zone. Batch extraction reports its match count and retains the earliest 5,000 matches for filtering and export. |
| Timeline / 时间线 · `timeline` | Merge pasted text and imported logs, filter by source, inspect raw timestamps and context at the original line and column, and export CSV or JSON. | Each imported file has a separate acquisition ID. Filtering and export use the earliest 5,000 events. Context on lines longer than 4,000 UTF-16 code units is excerpted around the match. Sorting does not resolve missing zones or establish causality. |
| Number bases / 进制 · `baseconvert` | Convert base 2–36 integers, inspect byte order or fixed-width two’s complement, and export filtered rows as CSV or JSON. | Automatic mode recognizes prefixes and byte sequences and uses the selected fallback for unmarked integers. In fixed-base mode, only a matching radix prefix is removed. Newlines and commas separate batch values. Automatic bytes show a negative integer’s magnitude. Fixed widths preserve the exact integer and report overflow before producing bytes. |
| UUID · `uuid` | Generate UUID v4/v7, inspect standard and Windows GUID byte order, and filter, copy or export batches. | Timestamp interpretation applies to RFC-variant v1, v6 and v7. The UUID inspector preserves the original time field and available precision. Batch export follows the active filters. |
| URL · `urltool` | URL components, normalization and inspection | Structural parsing does not check destination safety or fetch the target. |
| HTTP · `http` | Inspect request/response text | Text analysis is distinct from a network request and does not validate a server's behavior. |

## Navigation and bundled suite

| Workspace / ID | Purpose | Boundary |
| --- | --- | --- |
| Home / 首页 · `home` | Search, recent tools, text suggestions and navigation | Home can run a suggested Quick Decode, JSON operation or invisible-text inspection once. Other suggestions open the selected workspace with the original input. |
| CyberChef · `cyberchef` | Bundled upstream recipe engine and operations | Some upstream operations need external services. Offline resource policy prevents external requests; available modules/data and browser limits still apply. |

## Image metadata workflow

Overview places extracted capture details before the image's secondary analysis. The full table prioritizes populated common fields, supports Chinese/raw-name/value search and exports all metadata. Empty values can be included; more than 100 matching rows can be loaded progressively. No-metadata screenshots or re-shared photos are normal cases, not automatically failed analysis.

Capture time is kept as recorded. A timestamp without a declared zone must not be relabeled as UTC. GPS coordinates are displayed without online reverse-geocoding. Software metadata alone does not prove editing.

## Codec workflow

1. Paste a string or open a text file. Text files can use UTF-8 or UTF-16 with a BOM. The codec workbench preserves a leading BOM for inspection.
2. Search for a format or run **Quick Decode**. Results show the transform chain and readability clues. Readable input and inconclusive matches leave the output available for a manual candidate selection. Search candidates by content or method, then copy a result or apply it to the input for another pass.
3. Use **Inspect text** to count and locate zero-width characters, bidirectional controls, special spaces, and other invisible formatting. Select a location to highlight the source character. Filter by character category, browse every occurrence eight at a time, or enter a match number to select it directly in the source. Numbering follows the active filter. **Mark invisible characters** writes visible code-point markers to the output.
4. Use **More operations** for text cleanup and binary file to Hex or Base64 conversion. Select a byte format and use **Export Decoded Bytes** to leave the bytes intact when they do not represent text.

Manual options include Base32Hex, Base45, Ascii85, Z85, Base91, Base100, UUencode and XXencode. Classical options include Bacon (26 letters), A1Z26, Polybius (I/J), Tap code (C/K), the NATO alphabet, zigzag Rail Fence and Scytale. Base100 (legacy mapping) accepts data created with the previous Forensics++ format. The current Base100 follows the published emoji mapping.

The workflow draws on the searchable operations, result review and text tools described in the [public 随波逐流 feature list](https://khack.kodal.cn/articles/1626). See the [Base45 specification](https://www.rfc-editor.org/rfc/rfc9285.html), [Z85 specification](https://rfc.zeromq.org/spec/32/), and [Unicode format controls](https://www.unicode.org/versions/latest/ch23.pdf#page=16) for relevant format details.

## Chinese conversion shortcuts

| Action | Shortcut |
| --- | --- |
| Traditional → Simplified | `Ctrl/⌘ + Enter` |
| Simplified → Traditional | `Ctrl/⌘ + Shift + Enter` |

Standard/Taiwan glyph modes and Taiwan regional-phrase mode have different outputs. The phrase mode can convert vocabulary such as 软件/軟體 and 鼠标/滑鼠 in addition to script. Hong Kong mode selects its supported regional forms. Original whitespace, Latin text and emoji are preserved by the conversion workflow.

For unexpected behavior, see [troubleshooting](TROUBLESHOOTING.md) and include the specific operation, source version and a safe reproducible sample in a report.
