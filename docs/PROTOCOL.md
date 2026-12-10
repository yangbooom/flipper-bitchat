# bitchat BLE interop spec for Flipper Zero (public chat only)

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
| Noise, REQUEST_SYNC, prekeys, relay | No | Ignore safely (§10). |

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

- TTL: iOS originates packets with TTL **7** (`TC:8`, `BLEService.swift:32`). Use 7 for announces (direct-announce detection, §1) and for messages. REQUEST_SYNC is always TTL 0 (`BLEService+BoardAndNoiseHandlers.swift:60`). The Flipper does not need to relay.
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

## 12. Minimal implementation checklist (build order)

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
12. **Later.** Ed25519 verify of iPhone packets, LEAVE (0x03) on exit, central role, and Noise (needs X25519, ChaChaPoly, SHA-256 and the Noise XX state machine; out of scope).
