#include "noise.h"
#include "lib/monocypher/monocypher.h"

#include <string.h>

static const char protocol_name[] = "Noise_XX_25519_ChaChaPoly_SHA256";

static void hmac(const uint8_t key[32], const uint8_t* data, size_t len, uint8_t out[32]) {
    uint8_t pad[64], inner[32];
    memset(pad, 0x36, 64);
    for(int i = 0; i < 32; i++) pad[i] ^= key[i];
    bc_sha256_2(pad, 64, data, len, inner);
    memset(pad, 0x5c, 64);
    for(int i = 0; i < 32; i++) pad[i] ^= key[i];
    bc_sha256_2(pad, 64, inner, 32, out);
    crypto_wipe(pad, sizeof(pad));
}

// HKDF with two outputs (the third is never needed by XX)
static void hkdf2(const uint8_t ck[32], const uint8_t* ikm, size_t len, uint8_t o1[32], uint8_t o2[32]) {
    uint8_t temp[32], buf[33];
    hmac(ck, ikm, len, temp);
    buf[0] = 1;
    hmac(temp, buf, 1, o1);
    memcpy(buf, o1, 32);
    buf[32] = 2;
    hmac(temp, buf, 33, o2);
    crypto_wipe(temp, sizeof(temp));
}

static void nonce12(uint64_t n, uint8_t out[12]) {
    memset(out, 0, 4);
    for(int i = 0; i < 8; i++) out[4 + i] = (uint8_t)(n >> (8 * i)); // little-endian counter
}

void bc_noise_seal(
    const BcNoiseCipher* c,
    uint64_t n,
    const uint8_t* ad,
    size_t ad_len,
    const uint8_t* in,
    size_t len,
    uint8_t* out) {
    if(!c->has_key) {
        memmove(out, in, len);
        return;
    }
    uint8_t nonce[12];
    nonce12(n, nonce);
    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, c->k, nonce);
    crypto_aead_write(&ctx, out, out + len, ad, ad_len, in, len);
    crypto_wipe(&ctx, sizeof(ctx));
}

bool bc_noise_open(
    const BcNoiseCipher* c,
    uint64_t n,
    const uint8_t* ad,
    size_t ad_len,
    const uint8_t* in,
    size_t len,
    uint8_t* out) {
    if(!c->has_key) {
        memmove(out, in, len);
        return true;
    }
    if(len < BC_NOISE_TAG) return false;
    uint8_t nonce[12];
    nonce12(n, nonce);
    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, c->k, nonce);
    bool ok = crypto_aead_read(&ctx, out, in + len - BC_NOISE_TAG, ad, ad_len, in, len - BC_NOISE_TAG) ==
              0;
    crypto_wipe(&ctx, sizeof(ctx));
    return ok;
}

static void mix_hash(BcNoiseHs* hs, const uint8_t* data, size_t len) {
    bc_sha256_2(hs->h, 32, data, len, hs->h);
}

static void mix_key(BcNoiseHs* hs, const uint8_t dh[32]) {
    hkdf2(hs->ck, dh, 32, hs->ck, hs->c.k);
    hs->c.n = 0;
    hs->c.has_key = true;
}

static void dh(const uint8_t sk[32], const uint8_t pk[32], uint8_t out[32]) {
    crypto_x25519(out, sk, pk);
}

// encrypt_and_hash: out gets len (+16 once keyed) bytes
static size_t encrypt_hash(BcNoiseHs* hs, const uint8_t* in, size_t len, uint8_t* out) {
    bc_noise_seal(&hs->c, hs->c.n, hs->h, 32, in, len, out);
    size_t n = len + (hs->c.has_key ? BC_NOISE_TAG : 0);
    if(hs->c.has_key) hs->c.n++;
    mix_hash(hs, out, n);
    return n;
}

static bool decrypt_hash(BcNoiseHs* hs, const uint8_t* in, size_t len, uint8_t* out) {
    uint8_t h[32];
    memcpy(h, hs->h, 32);
    mix_hash(hs, in, len); // hash the ciphertext before out may overwrite it
    if(!bc_noise_open(&hs->c, hs->c.n, h, 32, in, len, out)) return false;
    if(hs->c.has_key) hs->c.n++;
    return true;
}

void bc_noise_init(
    BcNoiseHs* hs,
    bool initiator,
    const uint8_t s_sk[32],
    const uint8_t e_sk[32],
    const uint8_t* prologue,
    size_t prologue_len) {
    memset(hs, 0, sizeof(*hs));
    hs->initiator = initiator;
    // the name is 32 bytes: it is h itself, unhashed
    memcpy(hs->h, protocol_name, 32);
    memcpy(hs->ck, hs->h, 32);
    mix_hash(hs, prologue, prologue_len);
    memcpy(hs->s_sk, s_sk, 32);
    crypto_x25519_public_key(hs->s_pk, s_sk);
    memcpy(hs->e_sk, e_sk, 32);
    crypto_x25519_public_key(hs->e_pk, e_sk);
}

// XX: -> e | <- e, ee, s, es | -> s, se. initiator writes messages 0 and 2
bool bc_noise_my_turn(const BcNoiseHs* hs) {
    return hs->step < 3 && (hs->step % 2 == 0) == hs->initiator;
}

size_t bc_noise_write(
    BcNoiseHs* hs,
    const uint8_t* payload,
    size_t payload_len,
    uint8_t* out,
    size_t cap) {
    if(!bc_noise_my_turn(hs)) return 0;
    // msg1 goes out before any key, so its payload has no tag
    size_t need = (hs->step == 0 ? 32 : hs->step == 1 ? 32 + 48 + BC_NOISE_TAG : 48 + BC_NOISE_TAG) +
                  payload_len;
    if(need > cap) return 0;
    uint8_t shared[32];
    size_t off = 0;
    if(hs->step < 2) { // e
        memcpy(out, hs->e_pk, 32);
        mix_hash(hs, hs->e_pk, 32);
        off = 32;
    }
    if(hs->step == 1) { // ee, s, es (responder)
        dh(hs->e_sk, hs->re, shared);
        mix_key(hs, shared);
        off += encrypt_hash(hs, hs->s_pk, 32, out + off);
        dh(hs->s_sk, hs->re, shared);
        mix_key(hs, shared);
    }
    if(hs->step == 2) { // s, se (initiator)
        off += encrypt_hash(hs, hs->s_pk, 32, out + off);
        dh(hs->s_sk, hs->re, shared);
        mix_key(hs, shared);
    }
    crypto_wipe(shared, sizeof(shared));
    off += encrypt_hash(hs, payload, payload_len, out + off);
    hs->step++;
    return off;
}

int bc_noise_read(BcNoiseHs* hs, const uint8_t* msg, size_t len, uint8_t* payload, size_t cap) {
    if(hs->step >= 3 || bc_noise_my_turn(hs)) return -1;
    uint8_t shared[32];
    size_t off = 0;
    if(hs->step < 2) { // e
        if(len < 32) goto fail;
        memcpy(hs->re, msg, 32);
        mix_hash(hs, hs->re, 32);
        off = 32;
    }
    if(hs->step == 1) { // ee, s, es (initiator reads the responder's)
        dh(hs->e_sk, hs->re, shared);
        mix_key(hs, shared);
        if(len - off < 48 || !decrypt_hash(hs, msg + off, 48, hs->rs)) goto fail;
        off += 48;
        dh(hs->e_sk, hs->rs, shared);
        mix_key(hs, shared);
    }
    if(hs->step == 2) { // s, se (responder reads the initiator's)
        if(len < 48 || !decrypt_hash(hs, msg, 48, hs->rs)) goto fail;
        off = 48;
        dh(hs->e_sk, hs->rs, shared);
        mix_key(hs, shared);
    }
    size_t rest = len - off, tag = hs->c.has_key ? BC_NOISE_TAG : 0;
    if(rest < tag || rest - tag > cap) goto fail;
    size_t plen = rest - tag;
    if(!decrypt_hash(hs, msg + off, rest, payload)) goto fail;
    hs->step++;
    crypto_wipe(shared, sizeof(shared));
    return (int)plen;
fail:
    crypto_wipe(shared, sizeof(shared));
    hs->step = 0xFF; // dead
    return -1;
}

bool bc_noise_split(BcNoiseHs* hs, BcNoiseCipher* send, BcNoiseCipher* recv) {
    if(hs->step != 3) return false;
    uint8_t k1[32], k2[32];
    hkdf2(hs->ck, NULL, 0, k1, k2);
    // initiator sends with k1, responder with k2
    memcpy(send->k, hs->initiator ? k1 : k2, 32);
    memcpy(recv->k, hs->initiator ? k2 : k1, 32);
    send->n = recv->n = 0;
    send->has_key = recv->has_key = true;
    crypto_wipe(k1, sizeof(k1));
    crypto_wipe(k2, sizeof(k2));
    crypto_wipe(hs->e_sk, sizeof(hs->e_sk));
    crypto_wipe(hs->s_sk, sizeof(hs->s_sk));
    return true;
}
