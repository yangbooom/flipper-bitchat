#pragma once
// bitchat wire format, decode side. pure C, no furi: tools/proto_test.c runs it on the host.
// layout and rules: docs/PROTOCOL.md sections 1, 4, 5
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BC_ID_LEN  8
#define BC_KEY_LEN 32
#define BC_SIG_LEN 64

#define BC_FLAG_RECIPIENT  0x01
#define BC_FLAG_SIGNATURE  0x02
#define BC_FLAG_COMPRESSED 0x04
#define BC_FLAG_ROUTE      0x08 // v2 only
#define BC_FLAG_RSR        0x10

#define BC_TYPE_ANNOUNCE      0x01
#define BC_TYPE_MESSAGE       0x02
#define BC_TYPE_LEAVE         0x03
#define BC_TYPE_NOISE_HS      0x10
#define BC_TYPE_NOISE_ENC     0x11
#define BC_TYPE_FRAGMENT      0x20
#define BC_TYPE_REQUEST_SYNC  0x21
#define BC_TYPE_PREKEY_BUNDLE 0x24

// points into the decoded buffer, valid as long as it is
typedef struct {
    uint8_t version;
    uint8_t type;
    uint8_t ttl;
    uint8_t flags;
    uint64_t timestamp; // ms since epoch, utc
    const uint8_t* sender;
    const uint8_t* recipient; // NULL when broadcast
    uint8_t route_count;
    const uint8_t* route; // route_count * 8 bytes
    // compressed: deflate stream without the size prefix, original_size holds the inflated length
    const uint8_t* payload;
    uint32_t payload_len;
    uint32_t original_size;
    const uint8_t* signature; // NULL when unsigned
    size_t frame_len; // unpadded length that was consumed
} BcFrame;

/** exact-length decode first, then one PKCS#7 unpad and retry, like the iOS decoder */
bool bc_frame_decode(const uint8_t* buf, size_t len, BcFrame* out);

typedef struct {
    const uint8_t* nick;
    uint8_t nick_len;
    const uint8_t* noise_key; // x25519, 32 bytes
    const uint8_t* signing_key; // ed25519, 32 bytes
} BcAnnounce;

/** TLV 01 nick, 02 noise key, 03 signing key are required, others skipped */
bool bc_announce_parse(const uint8_t* payload, size_t len, BcAnnounce* out);

const char* bc_type_name(uint8_t type);

// ---- crypto (PROTOCOL.md 2, 3) ----

/** per platform: mbedtls on the Flipper (crypto_flipper.c), CommonCrypto in host tests */
void bc_sha256(const uint8_t* data, size_t len, uint8_t out[32]);

/** peerID = SHA-256(noise static public key)[0..8] */
void bc_peer_id(const uint8_t noise_pub[BC_KEY_LEN], uint8_t out[BC_ID_LEN]);

/** signing preimage from an unsigned encoding (or a frame cut before its signature):
 * TTL zeroed, signature and RSR flags cleared, padded with the legacy signing block rule.
 * returns its length, 0 when cap is too small */
size_t bc_signing_preimage(const uint8_t* unsigned_enc, size_t n, uint8_t* out, size_t cap);

/** verifies a decoded frame's Ed25519 signature against key. raw: the bytes it was decoded from */
bool bc_frame_verify(const uint8_t* raw, const BcFrame* f, const uint8_t key[BC_KEY_LEN]);

// ---- tx (PROTOCOL.md 1, 4, 5) ----

/** announce payload: TLV 01 nick, 02 noise key, 03 signing key. out needs 2 + nick_len + 68 */
size_t bc_announce_build(
    const char* nick,
    size_t nick_len,
    const uint8_t noise_pub[BC_KEY_LEN],
    const uint8_t sign_pub[BC_KEY_LEN],
    uint8_t* out);

/** signed broadcast frame as iOS sends it: v1, ttl 7, no recipient, not compressed, not padded.
 * sign_sk: monocypher ed25519 secret key (seed || public). returns its length, 0 if it does not fit */
size_t bc_frame_build(
    uint8_t type,
    uint64_t timestamp_ms,
    const uint8_t sender[BC_ID_LEN],
    const uint8_t* payload,
    size_t payload_len,
    const uint8_t sign_sk[64],
    uint8_t* out,
    size_t cap);

// ---- rx helpers (PROTOCOL.md 6, 7) ----

/** raw DEFLATE (RFC 1951) of a compressed payload. true only if it inflates to exactly
 * expect bytes, which must fit cap */
bool bc_inflate(const uint8_t* src, size_t len, uint8_t* dst, size_t expect, size_t cap);

#define BC_ASM_MAX 2048

/** one fragment reassembly at a time, fragments in order (as iOS sends them on one link) */
typedef struct {
    bool active;
    uint8_t sender[BC_ID_LEN];
    uint8_t id[8];
    uint16_t total, next;
    uint8_t type;
    size_t len;
    uint8_t buf[BC_ASM_MAX];
} BcAssembly;

/** feeds a decoded fragment frame (type 0x20). returns the length of the complete original
 * frame in a->buf once the last slice arrived, else 0 */
size_t bc_fragment_add(BcAssembly* a, const BcFrame* f);
