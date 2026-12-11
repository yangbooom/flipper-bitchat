# bitchat BLE interop spec for Flipper Zero (public chat + private DMs)

Source of truth: bitchat iOS v2.2.1 checkout (`../bitchat`). All citations are
`file:line` in that tree. Abbreviations: `BP` = `localPackages/BitFoundation/Sources/BitFoundation/`,
`BLE` = `bitchat/Services/BLE/`, `TC` = `bitchat/Services/TransportConfig.swift`.
Code wins over docs; where they disagree it is noted. Anything not established
from code is marked **UNCONFIRMED**.

All multi-byte integers are big-endian, except the PeerCapabilities bitfield (little-endian).

## 0. Minimal feature set

| Feature | Needed for public chat? | Notes |
|---|---|---|
| GATT server: service `F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5C`, char `A1B2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C5D` (write, write-no-rsp, notify) | **Yes** | Flipper as peripheral. iPhone connects as central. |
| Advertise 128-bit service UUID, connectable | **Yes** | No local name needed. |
| ATT MTU >= ~185 (ideally 512) | **Yes** | iOS fragments to fit `MTU-3`, but a fragment frame is >= 107 bytes (§6). |
| v1 frame encode/decode (14-byte header) | **Yes** | iOS sends announce and public message as v1. Also parse v2 headers. |
| Ed25519 (RFC 8032, SHA-512) sign | **Yes** | Unsigned announces and messages are dropped. |
| SHA-256 | **Yes** | Peer ID = SHA-256(noise pubkey)[0..8]. |
| X25519 keypair | Recommended | 32-byte key in announce. iOS does not check it for public chat (§1). |
| Ed25519 verify | Optional | Only to authenticate iPhone messages on the Flipper. |
| Fragment (0x20) reassembly, RX | **Yes** | iOS announces (~170-280 B) and long messages can arrive fragmented. |
| Fragment TX | No | Keep own frames under `MTU-3`, or split one frame across notifications (§8). |
| Raw DEFLATE inflate (RFC 1951) | Needed for RX of messages >= 100 B | Sender never needs to compress. |
| Wall clock within +/-120 s of UTC | **Yes** | Hard drop otherwise (§9). |
| Noise, REQUEST_SYNC, prekeys | No | Ignore safely (§10). Noise for private chats: §12. |
| Relay | No | Only useful with two links at once (§14). |

## 1. ANNOUNCE (type 0x01)

**Payload = TLV list, 1-byte tag, 1-byte length, value** (`bitchat/Protocols/Packets.swift:33-83`).

| Tag | Name | Value | Required by decoder |
|---|---|---|---|
| 0x01 | nickname | UTF-8 bytes, <= 255 (`Packets.swift:43`) | **yes** |
| 0x02 | noisePublicKey | 32-byte Curve25519 KeyAgreement (X25519) static public key (`Packets.swift:8`, `NoiseEncryptionService.swift:329-331`) | **yes** |
| 0x03 | signingPublicKey | 32-byte Ed25519 public key (`Packets.swift:9`, `NoiseEncryptionService.swift:102-103`) | **yes** |
| 0x04 | directNeighbors | N x 8-byte peer IDs, N <= 10, len % 8 == 0 (`Packets.swift:56-66`) | no |
| 0x05 | capabilities | `PeerCapabilities`, minimal LE bitfield, >= 1 byte (`BP/PeerCapabilities.swift:52-60`) | no |
| 0x06 | bridgeGeohash | UTF-8, 1..12 bytes (`Packets.swift:76-80`) | no |

Decoder rules (`Packets.swift:85-138`, `BP/TLVCoding.swift:135-165`):
- Tags 0x01..0x03 must all be present (`Packets.swift:129`). Order does not matter. Unknown tags are skipped (`Packets.swift:101`).
- A truncated value makes the whole announce invalid. Fewer than 2 trailing bytes are ignored (`TLVCoding.swift:139-141, 158-160`).
- The decoder does not check key lengths. But verify fails unless the Ed25519 key is 32 bytes (CryptoKit `PublicKey(rawRepresentation:)`, `NoiseEncryptionService.swift:512-521`). Parts of the UI expect a 32-byte noise key (`bitchat/App/PeerListModel.swift:173`). Send 32 + 32.
- The nickname is raw UTF-8 with no normalization on the wire. **UNCONFIRMED**: UI length limit. Use short ASCII.
- Capability bits: prekeys=1<<0, wifiBulk=1<<1, gateway=1<<2, groups=1<<3, board=1<<4, vouch=1<<5, meshDiagnostics=1<<6, bridge=1<<7, privateMedia=1<<8, privateMediaReceipts=1<<9, (reserved 1<<10), uwb=1<<11, loraBridge=1<<12 (`PeerCapabilities.swift:16-48`). **Flipper: omit TLV 0x05.** If the announce has `prekeys` or `privateMedia`, iOS starts a Noise handshake (`BLE/BLEService+AnnounceAndRebind.swift:37-47`).

Minimal Flipper announce payload: `01 <n> nick | 02 20 <x25519 pub> | 03 20 <ed25519 pub>` = 70+n bytes.

**Versions.** iOS sends announce as **v1**: `sendAnnounceNow` does not set a version, and the default is 1 (`BLE/BLEService+MessagingAPI.swift:852-861`, `BP/BitchatPacket.swift:56`). It sends public messages as **v1**: `buildSignedBroadcastPacket(version: UInt8 = 1)` (`BLE/BLEService.swift:804-826`). It also sends fragments as v1 unless source-routed (`BLE/BLEOutboundFragmentPlanner.swift:145-158`). The decoder accepts v1 and v2 from anyone (`BP/BinaryProtocol.swift:344`). The code says to keep announces on v1, because "v1-only clients would drop" v2 (`BLEService+AnnounceAndRebind.swift:13-16`). `announceV2` (0x2C) is parsed and then **ignored** (`BLE/BLEService+LinkEventsAndReception.swift:1046-1053`).

**Packet fields for announce:** type 0x01, TTL **7**, no recipient, signed, not compressed, not padded on the wire.
TTL 7 is significant: iOS treats `ttl == messageTTL (7)` as a *direct* announce. That makes the peer show as connected and binds the BLE link (`BLE/BLEAnnounceHandler.swift:177`, `BLE/BLEIngressLinkRegistry.swift:202-204`).

## 2. Peer ID

- `senderID` (8 bytes) = `SHA-256(noiseStaticPublicKey)[0..8]` (`BP/PeerID.swift:187-189`, `BP/Data+SHA256.swift:29-33`). The local ID is also built from the first 16 hex chars of the same fingerprint (`BLE/BLEService+NoiseSession.swift:492-500`).
- **The receiver checks it.** `PeerID(publicKey: announce.noisePublicKey)` must equal the packet senderID, or iOS rejects the announce (`senderMismatch`, `BLE/BLEAnnounceHandlingPolicy.swift:32-35`).
- Vector: pubkey `a0a1..bf` -> `00e988677eecf94c` (`docs/wire-format-test-vectors.json` `peerID`).
- **TOFU pin.** After a verified announce, iOS pins the Ed25519 key to that peer ID, also in persisted storage. A later announce with the same noise key but a different signing key is rejected (`BLEAnnounceHandlingPolicy.swift:94-103`, `BLEAnnounceHandler.swift:129-138`). **Persist both keypairs on the SD card.** If you regenerate keys, regenerate both so that you get a new peer ID.
- Peer-ID rotation (`docs/PEER-ID-ROTATION.md`) is a draft. Nothing in the app emits it, and receivers ignore 0x2C. It does not affect you today.

## 3. Signatures

**Algorithm.** Pure Ed25519 (CryptoKit `Curve25519.Signing`). It uses a dedicated signing key, not the Noise key, even though one comment says so (`NoiseEncryptionService.swift:102-103, 501-509, 525-540`). The 64-byte signature goes after the payload, and flag 0x02 is set.

**Signed bytes (preimage)** (`BP/BitchatPacket.swift:131-165`, `BP/MessagePadding.swift:94-100, 25-39`):
1. Encode the packet as on the wire with these changes: **signature absent (flag 0x02 clear)**, **TTL = 0**, **RSR flag 0x10 clear**, same version, timestamp, route and recipient, and the payload exactly as sent (compressed bytes and the original-size prefix, if compressed). No wire padding.
2. Let `n` = length of that encoding. Target = the first of {256, 512, 1024, 2048} that is `>= n + 16`, else `n`.
3. Let `p = target - n`. **Only if `1 <= p <= 255`**, append `p` bytes of value `p` (PKCS#7). Otherwise do not pad.
   - Effect: n <= 240 -> pad to 256. n in 241..256 -> **no pad**. n in 257..496 -> pad to 512. n in 497..768 -> **no pad**. n in 769..1008 -> pad to 1024, and so on.
4. Signature = Ed25519-sign(seed, preimage).

The `+16` only selects the bucket. The pad length is `target - n`, not `target - (n+16)`. A teammate's Rust codec uses the same two rules (wire rule §5, signing rule here), and both match the code cited above.

The verifier also accepts a second preimage: the same encoding padded with the *wire* rule, `optimalBlockSize` (§5). This is for iOS 2.0.0/2.1.0 compatibility (`BitchatPacket.swift:139-146`). Always sign with rule 2-3 above.

**Doc drift.** `docs/BLE-ARCHITECTURE-V3.md:251` says that "padding is signed". This is true only for the legacy *signing* block rule. Announce and message frames are **not padded on the wire** (`BLE/BLEOutboundPacketPolicy.swift:14-32`).

**Receiver enforcement:**
- **Announce:** It must be signed and verify against the Ed25519 key in the announce itself (self-signed), and it must pass the TOFU pin (`BLEAnnounceHandlingPolicy.swift:72-114`). An unverified announce is ignored completely: no peer list entry, no announce-back, no sync (`BLEAnnounceHandler.swift:200-207, 246`).
- **Public message:** It must verify against the signing key in the peer registry. The registry is filled by a verified announce, or by an identity persisted from an earlier session (`BLE/BLEPublicMessageHandler.swift:89-99`, `BLEService+MessagingAPI.swift:509-530`). Otherwise iOS drops it ("missing/invalid signature"). The display name comes from the verified announce (`BLEPublicMessageHandler.swift:103-112`, `BLE/BLEPeerSenderDisplayName.swift:18-26`). **So a verified announce must reach the iPhone before any message from that sender is shown.**
- REQUEST_SYNC and LEAVE are also verified against the registry key (`BLE/BLEService+BoardAndNoiseHandlers.swift:66-75`, `BLEService+MessagingAPI.swift:770-787`).

## 4. Public MESSAGE (type 0x02)

- **Payload = raw UTF-8 text.** There is no TLV, ID, nickname, mentions or channel field. Sender: `Data(content.utf8)` (`BLE/BLEService.swift:789-790`). Receiver: `String(data: payload, encoding: .utf8)` (`BLEPublicMessageHandler.swift:128`). Invalid UTF-8 is dropped.
- The message time is taken from the packet `timestamp` (ms) (`BLEPublicMessageHandler.swift:134`). The message ID is derived locally from sender, timestamp and content (`:139-145`). Mentions are parsed from the text (`@nick`) at UI level.
- Packet: v1, type 0x02, TTL 7, **no recipient flag** (an absent recipient or all-0xFF counts as broadcast, `BLE/BLEReceivePipeline.swift:166-169`), signed, flags = 0x02.
- The deliverable payload is capped at 65535 bytes (`BLEPublicMessageHandler.swift:123-126`). The text limit is 60000 chars (`TC:216`).

Worked v1 frame (vector `binaryProtocol.frames[v1_public_message]`, unsigned):
```
01 02 07 0000019ad20f2800 00 000a 1122334455667788 68656c6c6f206d657368
ver typ ttl timestamp(ms)   flg len  senderID          "hello mesh"
```
**v1 header layout** (`BP/BinaryProtocol.swift:24-37, 255-317`): `[0]` version, `[1]` type, `[2]` TTL, `[3..10]` timestamp u64 ms, `[11]` flags, `[12..13]` payloadLen u16. Then sender[8], then recipient[8] if 0x01, then payload, then sig[64] if 0x02. In v2, `[12..15]` is a u32 length, and route = `count u8 + 8*count` after the recipient if flag 0x08 is set (v2 only). `payloadLen` covers the payload, plus a 2-byte (v1) or 4-byte (v2) original-size prefix if compressed. It does **not** include the route or the signature (`BinaryProtocol.swift:240-246`). The decoder requires the frame to be consumed exactly (`:474`).

## 5. MessagePadding

- **Wire padding** (`BP/MessagePadding.swift:22, 25-39, 77-90`): buckets 256, 512, ..., 2048 in steps of 256. Target = the smallest bucket >= frame length (frames > 2048 stay as they are). Pad with PKCS#7 (`p` bytes of value `p`), only if `1 <= p <= 255`.
- **Which frames iOS pads:** only `noiseEncrypted` (0x11) and `noiseHandshake` (0x10). Announce, message, fragment, requestSync and the rest are **sent unpadded** (`BLE/BLEOutboundPacketPolicy.swift:14-32`, used at `BLE/BLEService+OutboundTransport.swift:44`).
- **Unpadding on RX** (`BinaryProtocol.swift:327-333`, `MessagePadding.swift:51-67`): first try to decode the buffer as-is. If that fails, read the last byte `L` (1..len). If the last `L` bytes all equal `L`, decode the first `len-L` bytes. The C decoder must do the same: an exact-length decode first, then a PKCS#7 retry.
- **Flipper TX:** do not pad announce or message frames.

## 6. Fragmentation (type 0x20)

**When iOS fragments:** before sending a non-fragment frame, iOS takes the minimum link limit over the selected links. For peripherals it uses `maximumWriteValueLength(.withoutResponse)` (= ATT_MTU-3). For subscribed centrals it uses `maximumUpdateValueLength`. If the encoded frame is larger than that minimum, iOS fragments it with `chunk = max(64, limit - 43)` (`BLE/BLEOutboundLinkPlanner.swift:59-68`, `BLE/BLEOutboundPacketPolicy.swift:8, 53-55`). Without a link limit, the default chunk is 469 (`TC:7`). File transfers are always fragmented. Because iOS takes the **minimum across all its links**, one phone with a small MTU nearby makes iOS fragment even to you.

**Fragment packet** (`BLE/BLEOutboundFragmentPlanner.swift:161-193`): v1, type 0x20, the same senderID, timestamp and TTL as the original, recipient = the original recipient (none for broadcast), **unsigned**, not padded. It can be compressed by the generic encoder (§7). Payload:
```
[0..7]   fragmentID (8 random bytes)
[8..9]   index  u16 BE (0-based)
[10..11] total  u16 BE
[12]     originalType
[13..]   slice of the FULL encoded original frame (header+sender+payload+signature)
```
**Reassembly rules** (`BLE/BLEFragmentAssemblyBuffer.swift:61-105`, `BLE/BLEFragmentHandler.swift:35-156`):
- Key = (senderID, fragmentID). Conditions: `0 < total <= 10000`, `index < total`, slice not empty. Fragment payload <= 1280 bytes (`BP/PacketPayloadLimits.swift:77, 110-111`). `originalType == 0x20` (nested) is rejected. `total` and `originalType` must match across all fragments.
- Concatenate the slices in index order, then decode as a normal frame. The decoded `type` must equal `originalType`. The inner packet then passes the same timestamp check (§9) and goes through normal dispatch with TTL forced to 0.
- iOS keeps an assembly for 30 s (`TC:188`).
- For C: cap concurrent assemblies (for example 2-4), cap total size (for example 2 KB), and drop originalType values you do not handle (0x21, 0x22, 0x24, 0x11, ...) without buffering them.

**Observed (2026-12-11, macOS bitchat -> Flipper, ATT MTU 414):** a 659-char message went out as 2 fragments with slices of 368 and 241 bytes (368 = 411 - 43, as above). Messages of 120 and 520 chars came compressed (flags 0x06) in one frame of 180 and 368 bytes.

**Can the Flipper avoid sending fragments?** Yes. A minimal announce is about `156 + nick` bytes, and a message is `86 + text` bytes. As a peripheral you can also split one frame across several notifications (§8), so a fragment TX path is not needed.
**Must it receive them?** **Yes.** iOS announces carry neighbors and capabilities and are about 170-280 bytes. Messages are fragmented whenever frame > `MTU-3` for any of iOS's links. With ATT MTU 185, a text over about 96 bytes is fragmented.

## 7. Compression

- iOS compresses the payload of **any** newly built packet if `payload >= 100` bytes (`BP/CompressionUtil.swift:54, 119`), if a byte-diversity probe suggests that it is compressible (`:114-134`), and if the result is strictly smaller (`:75`) (`BinaryProtocol.swift:211-227`).
  - **Disagreement (teammate note and doc drift):** "compresses payloads > 256 bytes" comes from the stale header comment at `BinaryProtocol.swift:47`. The code threshold is **100**. The value 256 only sets the probe sample size, and 512 switches the probe to the whole payload (`CompressionUtil.swift:123-132`).
- Per-type caps on the decoded payload (`BP/PacketPayloadLimits.swift:77-81, 97-115`): fragment 1280 B; announce, leave, noiseHandshake, prekeyBundle, ping and pong 4 KiB; requestSync 8 KiB; message 128 KiB. The teammate's figures match the code.
- Format: Apple `COMPRESSION_ZLIB` = **raw DEFLATE, RFC 1951, no zlib header or adler32** (`CompressionUtil.swift:71`, confirmed by the vector comment "raw-DEFLATE stored blocks"). Wire: flag 0x04, payload = `origSize` (u16 in v1, u32 in v2) followed by the deflate stream. `payloadLen` includes the size prefix. Limits: `origSize <= per-type cap` (announce 4 KB, message 128 KB) and `origSize <= compressed * 1032` (`BinaryProtocol.swift:417-453`, `PacketPayloadLimits.swift:58, 97-115`).
- **Inflater test gap:** every deflate vector in the official JSON is a *stored* block (BTYPE 00) and never exercises Huffman decoding. Also test this fixed-Huffman block (BTYPE 01, raw, from the teammate's bitchat-core; checked with Python `zlib.decompress(d, -15)`): 65 B `2bc94855c84d2dce50c82c56282d50c84b4d2c5228018ae5e517956428a42796a45a2b14a5e624562a1495e6e565e6a52b24e6e428a496a582d87a60a5e46b0700` -> 125 B `the mesh is up near the north gate; relay running all evening. the mesh is up near the north gate; relay running all evening.`
- **The sender can always skip compression.** An uncompressed payload of any size up to the type cap is accepted (`BinaryProtocol.swift:454-465`).
- **Incoming:** public messages with less than 100 bytes of UTF-8 are **never** compressed. English text >= 100 bytes will usually arrive compressed. Announce payloads are mostly random keys, so they rarely shrink. **UNCONFIRMED**: whether an iOS announce ever compresses. Fragment payloads are also eligible for compression. To show long iPhone messages, include a tiny inflater (for example tinf or uzlib, about 2 KB of code and no zlib). Without one, drop frames with flag 0x04.

## 8. BLE link behaviour

**GATT** (`BLE/BLEService+LinkLayerPeripheralRole.swift:396-401`): one primary service with one characteristic. Properties are `notify, write, writeWithoutResponse, read`. Permissions are `readable, writeable` (no encryption or bonding). A Flipper server needs at least **WriteWithoutResponse + Write + Notify** (iOS writes WWR, `BLE/BLEService+LinkEventsAndReception.swift:329, 382, 418`).
On discovery, iOS checks for `.write` (warns if missing) and needs `.notify` to subscribe (`BLE/BLEService+LinkLayerCentralRole.swift:289-307`). Testnet UUID `...4B5A` is DEBUG builds only (`BLE/BLEService.swift:17-22`). App Store builds use `...4B5C`.

**Data flow:**
- iPhone central -> Flipper peripheral: iOS sends `writeWithoutResponse` on the characteristic. **Each write is exactly one complete frame** (whole packet or one fragment packet). iOS never splits a frame across writes, because it fragments at `MTU-3` (§6).
- Flipper -> iPhone (notify): the iOS central side keeps a **byte stream per link** and cuts frames with `expectedFrameLength` (header + flags + lengths) (`bitchat/Services/NotificationStreamAssembler.swift:59-172`). A frame **may span several notifications**. Several frames may share one notification. There is no length prefix: the header gives the length. Leading PKCS#7 padding and all-zero tails are discarded. If a partial frame is still incomplete when a chunk arrives >= 250 ms after the frame started, the buffer is reset (`:116-133`, `TC:91`). Send the pieces of one frame back-to-back.
- Flipper central -> iPhone peripheral (optional role): the iOS write buffer appends a chunk only when `request.offset == buffered.count` and otherwise *overwrites at offset* (`BLE/BLEInboundWriteBuffer.swift:73-85`). A WWR always has offset 0, so **each write must be one whole frame** (or use an ATT long write). One write per frame, `<= MTU-3`.
- iOS sends its announce after it subscribes (`BLEService+LinkLayerCentralRole.swift:298-307, 415-428`). When a central subscribes to iOS, iOS announces 0.4 s later (`BLEService+LinkLayerPeripheralRole.swift:183-215`). **Flipper: send your announce when the iPhone enables the CCCD**, then re-announce every 5-15 s. iOS keeps a verified peer as reachable for 60 s after `lastSeen` (`TC:186-187`).

**MTU:** iOS gives no explicit request; CoreBluetooth negotiates as central. Fragment frames need `chunk(>=64) + 43` bytes, so **ATT_MTU < ~110 breaks reception entirely**. For iOS announces to arrive unfragmented, use ATT_MTU >= ~300. 512 is ideal. **Observed:** an iPhone (iOS bitchat 2.2.1) and the Flipper's full BLE stack settle on ATT MTU 414, the Flipper's `CFG_BLE_MAX_ATT_MTU`. A Flipper announce (164 B) then fits one notification.

**Advertising** (`BLE/BLERadioController.swift:85-88`): service UUID only, deliberately **no local name**. iOS scans with a service filter of `[serviceUUID]` (`:103-115`). Put the 128-bit UUID in the primary ADV PDU: flags (3 B) + UUID128 (18 B) = 21 B. Make it connectable (non-connectable adverts are ignored, `BLE/BLEConnectionScheduler.swift:91`). RSSI <= -90 dBm only queues the candidate (`:98-101`).
**Detectability or rotation impact:** a backgrounded iPhone does **not** put the UUID on air. iOS moves it into the Apple overflow bitmask (`docs/SERVICE-UUID-DETECTABILITY.md:45-51`). A Flipper scanning for the UUID therefore finds only iPhones that have the app in the foreground. → **Make the Flipper the peripheral.** iOS can scan for a service UUID from the background. Peer-ID rotation is not shipped (§2). Neither doc changes what you must advertise.

## 9. TTL, timestamps, dedup, clock skew

- TTL: iOS originates packets with TTL **7** (`TC:8`, `BLEService.swift:32`). Use 7 for announces (direct-announce detection, §1) and for messages. REQUEST_SYNC is always TTL 0 (`BLEService+BoardAndNoiseHandlers.swift:60`). A node with one link does not need to relay (§14).
- Timestamp: **u64 milliseconds since the Unix epoch, UTC** (`BLEService+MessagingAPI.swift:856`, `BLEReceivePipeline.swift:176`).
- **Clock-skew gate (hard):** every live packet (not RSR) must satisfy `|ts - now| <= 120000 ms`, or iOS drops it at ingress (`BLE/BLEIngressLinkRegistry.swift:278-303`, `TC:16`). This applies to announces, messages, and the inner packet after reassembly (`BLEFragmentHandler.swift:143`). Further checks: announce not older than 900 s (`BLEAnnounceHandlingPolicy.swift:41`, `BLEReceivePipeline.swift:164`), and broadcast message not older than 6 h (`BLEPublicMessageHandler.swift:180-191`, `TC:431`).
- **Flipper RTC is local time with no time zone.** You need a UTC offset setting, or you can learn the offset from the timestamp of the first iPhone packet. Keep a calibration knob.
- **Dedup:** key = `hex(sender)-timestamp-type-hex(SHA256(payload)[0..4])` (`BLEIngressLinkRegistry.swift:181-185`). The window is 300 s / 1000 entries (`TC:264-265`). Fragments are not deduped (`BLEReceivePipeline.swift:27`). Two different texts with the same ms are fine. An identical resend with the same timestamp is dropped. On your side, dedup the same way, because iOS relays copies.
- Self-loopback: iOS drops packets that claim its own senderID (`BLEIngressLinkRegistry.swift:139-142`).

## 10. Packets the iPhone sends on or after connect

| Type | When | Flipper action |
|---|---|---|
| 0x01 announce | After subscribe or connect, periodically, and as announce-back after it verifies yours (`BLEAnnounceHandler.swift:290-292`) | **Parse** (nickname and keys for display, and optional verify). |
| 0x24 prekeyBundle | Right after each announce (`BLEService+MessagingAPI.swift:875`) | Ignore. |
| 0x21 requestSync | Once per peer, about 1 s after a verified direct announce, directed to you, TTL 0, signed (`BLEService+AnnounceAndRebind.swift:506-507`, `bitchat/Sync/GossipSyncManager.swift:248, 499-518`). It is also broadcast periodically (`:464-477`). It can arrive fragmented. | **Ignore safely.** It asks you for packets that iOS is missing. Without an answer, iOS only lacks history. Never set RSR (0x10) yourself. |
| 0x10 noiseHandshake | Only if you advertise prekeys/privateMedia caps, if iOS has courier mail for you (`BLEService+AnnounceAndRebind.swift:37-47, 77-86`), or if the user opens a DM | Ignore for now. The DM will not establish. |
| 0x02 / 0x20 / 0x03 / 0x25 / 0x23 / ... | Mesh traffic relayed from other peers | Handle 0x02 and 0x20. Ignore the rest (iOS drops unknown types itself, `BLEService+LinkEventsAndReception.swift:1112-1116`). |

## 11. Test vectors (`docs/wire-format-test-vectors.json`)

Common `inputs`: noisePublicKey `a0..bf`, senderID `1122334455667788`, signingSeed `42`x32 -> signingPublicKey `2152f8d1...db12`, timestamp 1764460800000.
- `peerID` - SHA-256 of `a0..bf`, full fingerprint, and short ID `00e988677eecf94c`. Tests the peer ID derivation.
- `announcementPacket.cases[minimal]` - TLVs 01/02/03 for "alice". Use it for a byte-exact announce payload encoder.
- `announcementPacket.cases[full_with_neighbors_capabilities_bridge]` - adds TLVs 04, 05 (raw 896 -> `8003`) and 06. Use it to test that the decoder skips or accepts optional TLVs.
- `binaryProtocol.frames[v1_public_message]` - unsigned v1 type 2 "hello mesh". Gives `unpaddedHex` (encoder target) and `paddedHex` (256-byte PKCS#7, the decoder unpad path).
- `binaryProtocol.frames[v1_directed_signed]` - v1 with recipient and signature flags (dummy signature). Tests flag and offset handling.
- `binaryProtocol.frames[v2_routed_rsr_signed]` - v2 header, route and RSR. Decoder robustness only.
- `padding.pkcs7Samples` - basic pad and no-op.
- `padding.wireBlockSizes` - `optimalBlockSize` targets (§5).
- `padding.signingBlockSizes` - `signingBlockSize` targets (§3). These are *targets*: 241 -> 512 means "no pad applied", because 271 > 255.
- `peerCapabilities.cases` - LE minimal encoding (0 -> `00`, 256 -> `0001`).
- `fragmentation` - a 3-fragment split (chunk 64) of a v1 type-2 frame. It has fragmentID, payloads and the inner frame. Use it for reassembly.
- `wirePayloadInterop.cases[v1_uncompressed_compressible_payload]` - **the best signature test.** A real Ed25519 signature over `signingPreimageHex` (TTL 0, no sig flag, 274 B padded with `0xee` to 512). It gives `wireFrameHex` and `relayedWireFrameHex`, which differ only in TTL.
- `wirePayloadInterop.cases[v1_foreign_deflate_stored_block]` - a compressed v1 message (raw DEFLATE stored block) with its signature and preimage. Use it to test inflate and to check that the preimage keeps the compressed bytes.
- `wirePayloadInterop.cases[v2_routed_foreign_deflate_stored_block]` - the same with v2 and a route. Optional.
- Not needed for public chat (Noise or DM inner payloads; keep them for later): `noisePayload.cases` (type byte + body: 0x01 private_message, 0x02 read_receipt, 0x03 delivered, 0x20 private_file, 0x21 authenticated_peer_state), `privateMessagePacket` (TLV 0x00 messageID, 0x01 content), `authenticatedPeerStatePacket`, `filePacket`.

The repo tests check signatures with `isValidSignature` (`localPackages/BitFoundation/Tests/BitFoundationTests/WireFormatVectorTests.swift:240`), not by byte equality. **Confirmed NOT byte-exact** (teammate's Rust bitchat-core, ed25519-dalek): the vector signatures are randomized (CryptoKit `Curve25519.Signing` is non-deterministic), so deterministic RFC 8032 signing from seed `42..` does not reproduce `signatureHex`, even though the preimage is byte-identical and the vector signature verifies. The seed itself is a standard RFC 8032 seed: it derives `signingPublicKey` `2152f8d1...db12`, which is the check that your Ed25519 is the SHA-512 variant. Preimage reconstruction from both `wireFrameHex` and `relayedWireFrameHex` (TTL 4/5/6, RSR set) gives `signingPreimageHex` byte-exact, compressed cases included. In C: never compare signature bytes; assert `verify(sigHex, preimageHex, pub)`, preimage reconstruction, and sign-then-verify.

## 12. Private chat (Noise)

Scope: 1:1 text DMs over BLE between iOS and the Flipper. No relay, Nostr, files, groups or courier. Noise files are in `bitchat/Noise/`. `NSM` = `NoiseSessionManager.swift`, `NES` = `bitchat/Services/NoiseEncryptionService.swift`, `NPH` = `BLE/BLENoisePacketHandler.swift`.

### 12.1 Handshake protocol

| Item | Value | Source |
|---|---|---|
| Protocol name | `Noise_XX_25519_ChaChaPoly_SHA256` (exactly 32 bytes, so `h = name`, no hash) | `NoiseProtocol.swift:115-124, 406-417` |
| Pattern | XX: `-> e` / `<- e, ee, s, es` / `-> s, se`. Every DM session is XX. IK/NK/X are used elsewhere (courier, prekeys), not for DMs | `NoiseProtocol.swift:800-807`, `NoiseSession.swift:79-85, 109-115` |
| Prologue | **Empty.** `MixHash("")` is still applied (standard Noise) | `NoiseSession.swift:79-85` (no prologue passed), `NoiseProtocol.swift:579, 606-608` |
| Handshake payloads | **Empty in all three messages.** No identity data, no signature | `NoiseSession.swift:94, 134` (`writeMessage()` with the default `Data()`, `NoiseProtocol.swift:623`) |
| Message sizes | msg1 = 32 (e). msg2 = 96 (e 32, enc s 48, enc empty payload 16). msg3 = 64 (enc s 48, enc empty payload 16) | `NoiseProtocol.swift:631-660` |
| Handshake AEAD nonce | Standard Noise implicit counter, no wire prefix | `NoiseProtocol.swift:476` (`split` only turns the prefix on for transport), `:304-333` |
| HKDF | Standard Noise HKDF on HMAC-SHA256 | `NoiseProtocol.swift:419-444, 521-541` |
| Max handshake message | 2048 B, else dropped | `NoiseSecurityConstants.swift:35`, `NES:652-655` |

**Static key = TLV 0x02 key = peer ID.** When a handshake completes, iOS requires `SHA-256(remote static)[0..8] == senderID` of the handshake packets. Otherwise it fails with `peerIdentityMismatch` and drops the session (`NSM:744-748, 1189-1201`, `NPH:147-158`). Use the same X25519 static key that you announce in TLV 0x02 (§1, §2). The final handshake hash is not used for channel binding (`NoiseSession.swift:148`).

**Key checks on the remote e and s:** a 32-byte length, not all-zero, not in a 15-entry RFC 7748 low-order list (`NoiseProtocol.swift:872-944`). Optional on the Flipper, but cheap.

### 12.2 Who initiates, timeouts, failure

**iOS starts XX (sends msg1) when:**
- The user opens a DM with a peer that is connected or reachable and has no session (`bitchat/ViewModels/ChatPeerIdentityCoordinator.swift:397-408` → `BLE/BLEService+TransportConformance.swift:623-628`).
- iOS sends a DM, delivery ack or read receipt and no session is established. The DM is queued until the handshake is done (`BLEService+LinkEventsAndReception.swift:526-560`, `BLEService+NoiseSession.swift:529-543`).
- A verified direct announce arrives with `prekeys` or `privateMedia` caps, or iOS holds **any** courier mail and you have no session (`BLEService+AnnounceAndRebind.swift:32-47, 57-86`). So iOS can start a handshake without any user action.
- iOS gets a `noiseEncrypted` from you while it has no session (`NPH:261-280`), or a decrypt fails with a lifecycle error (`NPH:315-319`).
- Rekey or link revalidation: iOS checks every 60 s. It rekeys after more than 24 h idle or a session age of more than 21.6 h. It revalidates a cached session on a new direct link (`NES:124, 869-907`, `NoiseSession.swift:215-237`, `BLEService+NoiseSession.swift:45-70`). Both cases send a **fresh msg1 to an existing peer**.

**The responder (Flipper) must:** accept a 32-byte msg1 from any sender at any time, including while it already has an established session with that sender. Reply with msg2. On a valid msg3, replace the old session (if any) with the new one. iOS treats `len == 32` (or no existing session) as a fresh initiation (`NSM:580-583`, `NoiseSecurityConstants.swift:37-38`).

**Timeouts and retries (iOS side):**
- Initiator waits 10 s for msg2. On timeout it drops the attempt, then makes **one** recovery retry if the peer is still reachable. After that it waits for the next trigger (`NoiseSecurityConstants.swift:40-41`, `NSM:880-921, 248-336`, `BLEService+LinkEventsAndReception.swift:563-587` `retryOnTimeout: true`).
- Responder waits 20 s for msg3 (`NoiseSecurityConstants.swift:43-45`, `NSM:924-1007`).
- Rate limit: 10 handshake messages per peer per minute (initiations and received messages both count), and 30 globally. Excess handshake messages are rejected (`NoiseSecurityConstants.swift:70-78`, `NES:566-571, 646-664`). So a full XX costs iOS 2 of the 10 slots. Do not spam msg1.
- A msg1 that fails, or a responder that times out after iOS replaced an established session, restores the old session. Further unauthenticated msg1s are then ignored for 60 s while that session is established (`NSM:586-596, 801-811`, `NoiseSecurityConstants.swift:59-62`).

**Handshake failure:** iOS drops the session. Unless the manager owns the retry or the failure is an identity mismatch, iOS starts its own new handshake if no session is left (`NPH:139-169`).

**Tie-break when both sides send msg1:** each side compares the 16-char lowercase hex peer IDs. Because the IDs are fixed-length lowercase hex, this is `memcmp` of the 8 raw bytes (`BP/PeerID.swift:186-189, 355-358`). **The lower ID keeps the initiator role and ignores the other msg1. The higher ID drops its own attempt and responds** (`NSM:630-651`). The Flipper must apply the same rule.

**Minimal Flipper policy:** act as responder always. Initiate only when you have a DM to send and no session. On an incoming `noiseEncrypted` you cannot decrypt, either initiate (iOS accepts a fresh msg1 even while established) or ignore it and wait for the iOS retry.

### 12.3 Packet framing (types 0x10 and 0x11)

| Field | noiseHandshake 0x10 | noiseEncrypted 0x11 | Source |
|---|---|---|---|
| version | 1 | 1 (2 only for private files or a source route) | `BLEService+LinkEventsAndReception.swift:589-600`, `BLEService+NoiseSession.swift:599-608` |
| TTL | 7 | 7 | same, `TC:8` |
| senderID | own peer ID | own peer ID | same |
| recipient (flag 0x01) | **required** = the other peer's ID | **required** = the other peer's ID | same |
| signature (flag 0x02) | **none** | **none** | `signature: nil` in both. The comment at `BLEService+LinkEventsAndReception.swift:247-250` |
| payload | the raw Noise handshake message | `nonce32_BE ‖ ciphertext ‖ tag16` (§12.4) | `NPH:113-127`, `NoiseProtocol.swift:273-281` |
| timestamp | ms now. The ±120 s gate (§9) applies | same | `BLEIngressLinkRegistry.swift:278-303` |
| wire padding (iOS TX) | PKCS#7 to 256/512/... | same | `BLEOutboundPacketPolicy.swift:14-16` |
| compression | Not in practice: msg sizes < 100 B, and ciphertext fails the compressibility probe (§7). **UNCONFIRMED** for every case. Keep the 0x04 RX path | `BP/CompressionUtil.swift:54, 114-134` |

RX rules on iOS:
- 0x10 is handled only if `recipientID == iOS ID` (`NPH:110`).
- 0x11 is dropped if there is no recipient or the recipient is another ID (`NPH:203-211`).
- No signature check and no "known peer" check apply to either type. Authentication is the Noise static-key check in §12.1.
- The Noise peer is `packet.senderID` (`BLEService+LinkEventsAndReception.swift:986-991, 1061-1065`, `BLE/BLEReceivePipeline.swift:18`).

**Flipper TX:** no padding needed. iOS decodes an exact-length frame first (§5). Use v1 and flags `0x01`.

**Flipper RX:**
- iOS frames arrive padded, so a handshake frame from iOS is 256 B. A DM frame is 256 B up to about 165 B of text with a UUID message ID, and 512 B above that.
- **512-byte frames exceed ATT MTU 414 (and 256-byte frames exceed MTU 185), so iOS fragments them.** Fragment reassembly (§6) must accept `originalType` 0x10 and 0x11. This replaces the "drop 0x11" advice in §6 once DMs are enabled.
- The fragments of a directed packet carry the recipient (§6).

### 12.4 Transport encryption

| Item | Value | Source |
|---|---|---|
| Split | standard `HKDF(ck, "")` → (k1, k2). **Initiator sends with k1, responder sends with k2** | `NoiseProtocol.swift:476-494, 759-762` |
| AEAD | ChaCha20-Poly1305, **IETF / RFC 8439**, 96-bit nonce | CryptoKit `ChaChaPoly`, `NoiseProtocol.swift:243-252, 269` |
| AEAD nonce (12 B) | `00 00 00 00 ‖ LE64(n)` (standard Noise) | `NoiseProtocol.swift:241-252` |
| Wire payload | `BE32(n) ‖ ciphertext ‖ tag(16)`. Overhead 20 B | `NoiseProtocol.swift:273-281`, `NoiseSecurityConstants.swift:16-18` |
| Counter | Per direction, starts at 0 after split, +1 per message. The sender refuses `n > 2^32-2` | `NoiseProtocol.swift:162-165, 262-271` |
| Receiver nonce | Taken from the 4-byte prefix, **not** from a local counter. Sliding replay window of 1024. Duplicates and too-old nonces are rejected (dropped without killing the session). Out-of-order delivery is accepted | `NoiseProtocol.swift:173-239, 304-316`, `NPH:305-313` |
| Associated data | **empty** | `NoiseSession.swift:183, 209` (default `Data()`) |
| Size limits | plaintext <= 65535. ciphertext <= 65555 | `NoiseSecurityConstants.swift:14, 94-97` |
| Message rate | 100/s per peer, 500/s global. Excess messages are dropped | `NoiseSecurityConstants.swift:72-78`, `NES:692, 774` |
| Session lifetime | 24 h hard (encrypt and decrypt throw). iOS rekeys earlier with a new XX (§12.2). There is no in-band Noise `REKEY` | `NoiseSecurityConstants.swift:64-68`, `NoiseSession.swift:160-168, 190-195` |

Handshake messages use the standard implicit nonce. **Only** transport messages carry the 4-byte prefix (`NoiseSession.swift:148` `useExtractedNonce: true`).

**Monocypher note:** use `crypto_x25519` for DH. For the AEAD use `crypto_aead_init_ietf` (the RFC 8439 variant). **Do not** use `crypto_aead_lock`, which is XChaCha20. `crypto_aead_write`/`read` re-key the context after each call, so init a fresh context for each message. Check against `NoiseTestVectors.json` (§12.7). HMAC-SHA256 and SHA-256: use mbedtls.

### 12.5 Plaintext inside 0x11

`plaintext = type(1) ‖ body` (`BLENoisePayloadFactory.swift:30-35`, dispatch at `NPH:219-248`).

| Type | Name | Body | Flipper |
|---|---|---|---|
| 0x01 | privateMessage | TLV, see below | **TX + RX** |
| 0x02 | readReceipt | UTF-8 message ID of the message that was read, no TLV (`BLENoisePayloadFactory.swift:12-14`) | RX: optional. TX: optional |
| 0x03 | delivered | UTF-8 message ID, no TLV (`BLENoisePayloadFactory.swift:16-18`) | **TX recommended**, RX optional |
| 0x21 | authenticatedPeerState | `01 ‖ TLV(01 caps LE) ‖ TLV(02 ed25519 pub)` (`Packets.swift:140-215`) | Ignore. iOS sends it right after every handshake and re-probes (`BLEService+NoiseSession.swift:263-283, 349-370`). Sending it is not required for text |
| 0x22, 0x10-0x12, 0x06-0x08, 0x20, 0x23-0x25 | Nostr route, verify, vouch, groups, voice, file, UWB, Wi-Fi | — | Ignore silently |

All values: `BitchatProtocol.swift:74-108`. 0x09 is a legacy alias of 0x20 (`:113-117`). iOS ignores unknown type bytes (`NPH:225-228`).

**privateMessage body** (`Packets.swift:218-340`):
```
00 <len u8> <messageID UTF-8>      // tag 0x00
01 <len u8> <content UTF-8>        // tag 0x01, content <= 255 bytes
```
- Tag order on encode is ID first, then content. The decoder accepts any order. Both tags are required. A duplicate tag, an unknown tag or invalid UTF-8 rejects the whole message (`Packets.swift:292-338`). Tag 0x02 (u16 length, extended content) is decoded but used only for Nostr media; BLE DMs never carry it (`Packets.swift:218-262`, `BLEService+LinkEventsAndReception.swift:520-524`).
- iOS uses `UUID().uuidString` (36 chars, uppercase) as the ID (`bitchat/ViewModels/ChatPrivateConversationCoordinator.swift:215`, `BLE/BLEService+MessagingAPI.swift:734`). Any UTF-8 string of 1-255 bytes is decoded. **Use a fresh unique ID per message.** iOS drops a DM whose ID it has already seen in that chat (`ChatPrivateConversationCoordinator.swift:1013`).
- Content longer than 255 UTF-8 bytes is refused by iOS on send (`BLEService+LinkEventsAndReception.swift:520-524`). Keep Flipper TX at 255 bytes or less.
- Display time = packet timestamp. Nickname = from your verified announce, or "Unknown" (`ChatTransportEventCoordinator.swift:368-390`).
- Avoid content that starts with `[FAVORITED]` or `[UNFAVORITED]`. iOS consumes these as favorite notifications and does not show them (`ChatPrivateConversationCoordinator.swift:980-983`).

**Acks:**
- On every privateMessage it accepts, iOS sends `delivered(messageID)` automatically (`ChatTransportEventCoordinator.swift:391`, `BLEService+MessagingAPI.swift:741-749`).
- It sends `readReceipt(messageID)` only if the chat is open and read receipts are on (`ChatPrivateConversationCoordinator.swift:1022-1035`, `BLEService+MessagingAPI.swift:411-419`).
- iOS keeps each outgoing DM in its router outbox **until a delivered or read ack arrives**. It resends with the same ID after a new handshake or reconnect, and can fail over to other transports (`MessageRouter.swift:288-311, 1333-1378`). **If no ack is sent, nothing breaks.** The iOS message stays at "sent", and resends arrive, which you must dedup by ID. Sending `03 ‖ id` stops this.

### 12.6 Things that make iOS drop or refuse

- The static key in msg2 or msg3 does not hash to your senderID: terminal failure (§12.1).
- Wrong or missing recipient on 0x10 or 0x11: ignored (§12.3).
- The timestamp is outside ±120 s: dropped at ingress, as for every packet (§9).
- msg1 is not exactly 32 bytes while iOS already has a session with you: treated as non-initial and ignored (`NSM:656-667`). Keep the msg1 payload empty.
- More than 10 handshake messages per minute per peer: rejected (§12.2).
- 0x11 while iOS has no session: dropped, and iOS initiates a handshake. The message is lost unless iOS is between msg2 and msg3, where up to 4 packets are deferred for 20 s (`NPH:74-85, 261-280`). **Send DMs only after msg3 is sent or received.** If a message is lost, resend it after the new handshake with the same ID.
- A bad tag, a replay or an oversized ciphertext is dropped silently. The session stays (`NPH:339-360`).
- A sender blocked by the user: dropped (`ChatTransportEventCoordinator.swift:372-375`).
- **Capabilities:** a peer with no TLV 0x05 gets no automatic handshake on announce, unless iOS holds courier mail (§12.2). The user can still open a DM from the peer list. Opening the DM triggers XX if the peer is connected or reachable. Text DMs need no capability bit. **UNCONFIRMED:** that no UI path hides the DM option for a peer without capabilities. Nothing found that gates it.
- iOS sends DMs over BLE only if the peer is connected or reachable (verified announce, §1). Otherwise the router queues them (`bitchat/Services/MessageRouter.swift:288-345`).

### 12.7 Test vectors

| File | Covers | Bitchat-specific? |
|---|---|---|
| `bitchatTests/Noise/NoiseTestVectors.json` | 2 standard cacophony-style `Noise_XX_25519_ChaChaPoly_SHA256` vectors: fixed static and ephemeral keys, **non-empty prologue and payloads**, msg1-3 ciphertexts, handshake hash (vector 1 only), then 3 transport messages with the **implicit** nonce. The responder sends first after the handshake (`NoiseProtocolTests.swift:855-893`) | **No.** Tests X25519, HKDF, ChaChaPoly and the XX state machine byte-exact. It does not test the 4-byte nonce prefix, the empty prologue or the framing |
| `docs/wire-format-test-vectors.json` `noisePayload.cases` | type byte + body for 0x01, 0x02, 0x03, 0x20, 0x21 | yes (plaintext only) |
| `docs/wire-format-test-vectors.json` `privateMessagePacket` | TLV body: ID `msg-vec-0001`, content `hello from bitchat` → `000c6d73672d7665632d30303031011268656c6c6f2066726f6d2062697463686174` | yes |
| `docs/wire-format-test-vectors.json` `authenticatedPeerStatePacket` | 0x21 body (caps 896, key `2152f8d1…db12`) | yes |
| `docs/courier-test-vectors.json` | Courier envelope TLV, tag and signing. Not used for DMs | no |

**No official vector covers the bitchat transport framing** (4-byte BE nonce prefix, empty AD, 0x10/0x11 frames). The walk-through below fills this gap. It was **derived, not taken from iOS**: a stdlib-only Python reference of the code cited above, which first reproduces both `NoiseTestVectors.json` vectors byte-exact (handshake messages, handshake hash and transport ciphertexts).

### 12.8 Hex walk-through (derived)

Synthetic keys (X25519 private scalars before clamping): iOS static `11`x32, iOS ephemeral `22`x32, Flipper static `33`x32, Flipper ephemeral `44`x32. iOS initiates and the Flipper responds. Prologue and payloads are empty. ts = 1764460800000 (`0x0000019ad20f2800`).

```
iOS  static pub  7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13  peerID d19bf3f082782c87
Flp  static pub  7b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b14  peerID 19bd195f8fa9ecb9
msg1 (32)  0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20
msg2 (96)  ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b   e_r
           5cda1c2d8029877d73fad62823946ccd0c5da35c129100f43d33a59cf19ea8fc
           dcc0e3e57a6099ef8d8c471633442810                                   enc(s_r)+tag
           a99edb7da3ca516b038ed0156b450aa1                                   enc("")=tag
msg3 (64)  f4e4988e97bdcbf0f799d02dd2242624bda72d200e97e322c4f723213896a31e
           b29e17e6915bc06de3d67746da5395fe                                   enc(s_i)+tag
           08bd7194f8e61f2eca7b0de2e0dfa87d                                   enc("")=tag
handshake hash  0e8437c2e82def6ded29eb65663dc6e025716aca43a16a2a8a8a8f1d421c64d4
k1 (iOS->Flp)   141399b149034c671cc52b0ec1fcb71262d7ad66908d693bebe61b7b96344a35
k2 (Flp->iOS)   60527cc7e2d79cdaddd51660085b843ccd6f6c53947fc6c3cf13a11b0eb9af74
```

msg1 frame, iOS → Flipper. It is 62 B, and iOS pads it to 256 on the wire with `c2` x 194:
```
01 10 07 0000019ad20f2800 01 0020 d19bf3f082782c87 19bd195f8fa9ecb9 <msg1>
```
msg2 frame, Flipper → iOS (126 B, unpadded): `01 10 07 0000019ad20f2864 01 0060 19bd195f8fa9ecb9 d19bf3f082782c87 <msg2>`.

**Private message frame, Flipper → iOS**: ID `msg-vec-0001`, text `hi from flipper`, Flipper send nonce 0, key k2, ts + 1000:
```
plaintext (32): 01 | 00 0c 6d73672d7665632d30303031 | 01 0f 68692066726f6d20666c6970706572
                typ  tag len "msg-vec-0001"            tag len "hi from flipper"

frame (82 B):
01 11 07 0000019ad20f2be8 01 0034 19bd195f8fa9ecb9 d19bf3f082782c87
ver typ ttl timestamp      flg len  sender(Flp)      recipient(iOS)
00000000                                                          nonce BE32 = 0
799e0025d98101ecd53264a70ad3dd47661279fbcf4efc464f0e3e24348d3dc4  ciphertext (32)
de67412ea731d12a6c9473f485e4a78c                                  Poly1305 tag
```
**Delivered ack, iOS → Flipper** (iOS send nonce 0, key k1, ts + 1100): plaintext `03 6d73672d7665632d30303031`. Frame (63 B, 256 on the wire):
`01 11 07 0000019ad20f2c4c 01 0021 d19bf3f082782c87 19bd195f8fa9ecb9 00000000 242bcbc7ac0db4f469d3ef87ede431e13a179fc0e4ff87bcccb7173edc`.

In real traffic, iOS's first k1 message is usually 0x21 peer state, not the ack (§12.5). Nonces still start at 0 in each direction.

### 12.9 Minimal Flipper implementation checklist

1. **Crypto primitives.** X25519 (`crypto_x25519`), ChaCha20-Poly1305 IETF (`crypto_aead_init_ietf`, a fresh context per message), and SHA-256 + HMAC-SHA256 (mbedtls). Build the Noise HKDF on top. Gate: both `NoiseTestVectors.json` vectors byte-exact. This needs prologue and payload support in the test harness only.
2. **Static key.** Reuse the persisted X25519 key from TLV 0x02. peerID = SHA-256(pub)[0..8] (§2).
3. **XX responder.** Per peer (1-2 slots), keep `{state, h, ck, k, n, e_priv, re, rs}`. On 0x10 with recipient = me: if the payload is 32 B, (re)start as responder and send msg2 (empty payload). If the payload is 64 B and you are waiting for msg3, finish, check `SHA-256(rs)[0..8] == senderID`, split, and set the send key to **k2** and the receive key to **k1**. Drop the state after 20 s without msg3.
4. **XX initiator (optional, for Flipper-first DMs).** Send msg1 (32 B). On msg2, send msg3. send = **k1**, receive = **k2**. Time out after 10 s. On crossed msg1s, the lower peer ID stays initiator.
5. **Framing.** 0x10/0x11 frames: v1, TTL 7, flags 0x01, recipient = peer, unsigned, unpadded. RX: unpad, reassemble fragments of type 0x10/0x11, drop if recipient != me.
6. **Transport.** TX: `BE32(n) ‖ AEAD(k_send, 00000000‖LE64(n), pt, ad="")`, then n++. RX: read n from the prefix, reject if it has been seen or is too old (a 64-bit bitmap window is enough), open with AD empty, then mark n as seen.
7. **privateMessage RX.** Type 0x01 → parse TLV 00/01, dedup by ID, show it. Then send `03 ‖ id` (delivered).
8. **privateMessage TX.** `01 ‖ 00 len id ‖ 01 len text` (text <= 255 B, unique ID such as a UUID string). Keep it until 0x03 or 0x02 arrives. Resend it with the same ID after a new handshake.
9. **Ignore** 0x21, 0x22 and the other types. Ignore 0x02 or show "read".
10. **Session lifetime.** RAM only. After a reboot there is no session; iOS's next 0x11 triggers its handshake, or the Flipper initiates. No rekey logic is needed on the Flipper: accept iOS's fresh msg1.

## 13. Minimal implementation checklist (build order)

1. **Identity.** On first boot, generate an Ed25519 seed and an X25519 keypair, and persist both to the SD card. peerID = SHA-256(x25519_pub)[0..8]. Test against the `peerID` vector. Crypto pitfall: the library must be **SHA-512 Ed25519 (RFC 8032)**. For example, Monocypher's default `crypto_eddsa_*` uses BLAKE2b; use its optional `monocypher-ed25519` (**verify with the vectors**).
2. **Clock.** Get UTC ms from the RTC plus a configurable offset. Optionally learn the offset from incoming iPhone timestamps. Without this, nothing is accepted (±120 s).
3. **Advertise + GATT server.** Connectable advert with UUID128 `F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5C`, a service with the characteristic `A1B2C3D4-...-4C5D` (WWR, write, notify), and an ATT MTU as large as possible (aim for 512, >= 185 minimum).
4. **RX framing.** Each incoming write is one frame. Decode the v1/v2 header. Try an exact-length decode first, then PKCS#7 unpad and retry. Check `offset == len`. Reject unknown versions. Test with the `binaryProtocol` vectors.
5. **Dispatch + dedup.** Use the dedup key from §9 with a small ring of about 64 entries. Handle 0x01, 0x02 and 0x20. Ignore everything else.
6. **Fragment reassembly.** Use §6 with small caps. Test with the `fragmentation` vector.
7. **Announce parse.** Decode the TLVs. Check SHA-256(noiseKey)[0..8] == senderID. Store (peerID -> nick, ed25519 pub). Optional: verify the signature.
8. **Signing preimage + Ed25519 sign.** Use §3. Test against `wirePayloadInterop[v1_uncompressed_compressible_payload]`.
9. **Send announce.** v1, type 0x01, TTL 7, no recipient, TLV 01/02/03, signed, unpadded, uncompressed. Send it when the CCCD is enabled and every 5-15 s. Notify it in `MTU-3` pieces back-to-back. Expect an iOS announce-back as the success signal: the Flipper appears in the iPhone peer list.
10. **Send public message.** v1, type 0x02, TTL 7, payload UTF-8 (< 100 B is safe on all paths), signed.
11. **Receive public message.** UTF-8 payload, time = header timestamp, nickname from the stored announce. Then add raw DEFLATE inflate for flag 0x04 (messages >= 100 B).
12. **Later.** Ed25519 verify of iPhone packets, LEAVE (0x03) on exit, central role, and Noise private chat (build order in §12.9).

## 14. Relay

A relay forwards frames between links. It is useful only when the node has two links or more. Each link must go to a different device.

### 14.1 What iOS relays

Source: `RelayController.decide` (`bitchat/Services/RelayController.swift`), called from `scheduleRelayIfNeeded` (`BLEService+LinkEventsAndReception.swift:1153-1193`) after the type handlers.

- **Never relayed:**
  - REQUEST_SYNC (0x21), which is link-local.
  - Frames with TTL <= 1.
  - Frames from yourself.
  - Frames whose recipient is yourself.
- **Unknown types are dropped and not relayed.** Invalid content is not relayed either: iOS skips the relay step for a bad board post, a forged leave, and similar (`:1072-1116`).
- **New TTL:** `min(ttl, 7) - 1`. The TTL is not covered by the signature (§3), so the frame stays valid.
- **Handshakes (0x10), directed fragments and directed 0x11:** always relayed after a jitter of 10-35 ms (handshakes) or 20-60 ms.
- **Fragments:** relayed one by one with the fragment TTL cap: 7 on a sparse mesh, 5 when the node has 6 or more links. The next hop reassembles them.
- **Broadcasts on a sparse mesh (2 links or fewer):** relayed at the full incoming TTL, after a jitter of 10-40 ms. Denser meshes clamp the TTL to 5-6 and wait longer, so that a duplicate can cancel the relay.
- **Dedup:** the dedup key of §9. A copy that arrives again is not relayed again.

### 14.2 Flipper: two links

The Flipper's GATT server takes one phone (its own advertising stops after the first connection). The second link is outgoing:
- The Flipper scans for the bitchat service UUID and connects as a central (full BLE stack only).
- It discovers the characteristic and its descriptors, then writes `0x0001` to the CCCD.
  - **macOS puts other descriptors before the CCCD.** On macOS, `value handle + 1` answers ATT error 0x03 (write not permitted).
- It writes frames without response, in `MTU - 3` pieces. iOS joins the pieces per central (`pendingWriteBuffers`, `BLEService+LinkLayerPeripheralRole.swift:276`).
- **Notifications over 251 bytes** (MTU 414) reach the ST stack's host only as `ACI_GATT_NOTIFICATION_EXT` events, in pieces with an offset. Enable them with `aci_gatt_set_event_mask` (bit `0x00400000`), and restore the mask on exit.
- **The peer also uses the Flipper's GATT server over the same link.** macOS subscribes and writes frames to the Flipper's characteristic over the connection that the Flipper opened. Writes arrive with the connection handle of the outgoing link: count them as that link.
- **Same device on both links:** iOS sends its own announce with TTL 7 only to its direct neighbours (§1). If the TTL-7 announces on both links have the same sender, the second link reached the phone again. Drop it and avoid that address for a few minutes.

### 14.3 Flipper relay rules

The Flipper relays only to the link the frame did not come from. It relays these frames:
- A verified announce or a verified public message.
- Every fragment, as it arrives.
- 0x10 and 0x11 frames for another recipient. They are sealed and the Flipper cannot check them, so like iOS it forwards them as they are.

It does not relay other types. There is no jitter. Dedup is an FNV-1a hash of the wire frame with the TTL byte set to 0, over the last 64 relayed frames.

Tested live: the iPhone was on the GATT server and the Mac on the outgoing link. Each device's TTL-7 announces reached the other with TTL 6. A public message from the Mac was verified, shown and relayed to the iPhone with TTL 6.
