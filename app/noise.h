#pragma once
// Noise_XX_25519_ChaChaPoly_SHA256 (noiseprotocol.org rev 34), both roles. Pure C: SHA-256 comes
// from bc_sha256_2 (platform), X25519 and ChaCha20-Poly1305 (IETF) from Monocypher.
// No randomness inside: the caller supplies the ephemeral key, so tests can be deterministic.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BC_NOISE_KEY 32
#define BC_NOISE_TAG 16

/** SHA-256 over a || b (b may be empty). per platform like bc_sha256 */
void bc_sha256_2(const uint8_t* a, size_t alen, const uint8_t* b, size_t blen, uint8_t out[32]);

typedef struct {
    uint8_t k[BC_NOISE_KEY];
    uint64_t n;
    bool has_key;
} BcNoiseCipher;

/** ChaChaPoly with nonce n: out = ciphertext || tag (len + 16). no key: copies */
void bc_noise_seal(
    const BcNoiseCipher* c,
    uint64_t n,
    const uint8_t* ad,
    size_t ad_len,
    const uint8_t* in,
    size_t len,
    uint8_t* out);
/** len includes the tag. false on a bad tag */
bool bc_noise_open(
    const BcNoiseCipher* c,
    uint64_t n,
    const uint8_t* ad,
    size_t ad_len,
    const uint8_t* in,
    size_t len,
    uint8_t* out);

typedef struct {
    uint8_t ck[32], h[32];
    BcNoiseCipher c;
    uint8_t s_sk[32], s_pk[32], e_sk[32], e_pk[32];
    uint8_t rs[32], re[32];
    bool initiator;
    uint8_t step; // handshake messages done: 0..3
} BcNoiseHs;

void bc_noise_init(
    BcNoiseHs* hs,
    bool initiator,
    const uint8_t s_sk[32],
    const uint8_t e_sk[32],
    const uint8_t* prologue,
    size_t prologue_len);

/** whose turn: true if this side writes the next handshake message */
bool bc_noise_my_turn(const BcNoiseHs* hs);

/** next handshake message with payload. returns its length, 0 if out of turn or cap too small */
size_t bc_noise_write(
    BcNoiseHs* hs,
    const uint8_t* payload,
    size_t payload_len,
    uint8_t* out,
    size_t cap);
/** reads the peer's next handshake message. returns the payload length, -1 on failure (then the
 * handshake is dead) */
int bc_noise_read(BcNoiseHs* hs, const uint8_t* msg, size_t len, uint8_t* payload, size_t cap);

/** after 3 messages: transport ciphers for this side. the peer's static key is in hs->rs */
bool bc_noise_split(BcNoiseHs* hs, BcNoiseCipher* send, BcNoiseCipher* recv);
