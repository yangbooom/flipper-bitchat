// host check for app/proto.c against bitchat's official vectors (tools/vectors.h), plus, when given,
// a local capture of real frames (rx.log lines; never committed: it identifies real devices):
// cc -Wall -Wextra -fsanitize=address,undefined -I app -I tools app/proto.c app/lib/monocypher/*.c \
//   app/lib/uzlib/*.c tools/proto_test.c -o /tmp/proto_test && /tmp/proto_test [captures/rx.log]
#include <CommonCrypto/CommonDigest.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "proto.h"
#include "vectors.h"
#include "lib/monocypher/monocypher-ed25519.h"

#define BUF 4096

void bc_sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    CC_SHA256(data, (CC_LONG)len, out);
}

static size_t unhex(const char* s, uint8_t* out) {
    size_t n = strlen(s) / 2;
    for(size_t i = 0; i < n; i++) sscanf(&s[i * 2], "%2hhx", &out[i]);
    return n;
}

static bool eq_hex(const uint8_t* p, size_t len, const char* hex) {
    uint8_t buf[BUF];
    return unhex(hex, buf) == len && memcmp(p, buf, len) == 0;
}

static void frames(void) {
    uint8_t buf[512];
    for(size_t i = 0; i < sizeof(vec_frames) / sizeof(vec_frames[0]); i++) {
        const VecFrame* v = &vec_frames[i];
        const char* forms[2] = {v->unpadded, v->padded};
        for(int k = 0; k < 2; k++) {
            size_t len = unhex(forms[k], buf);
            BcFrame f;
            assert(bc_frame_decode(buf, len, &f));
            assert(f.version == v->version && f.type == v->type && f.ttl == v->ttl);
            assert(f.timestamp == v->ts);
            assert(eq_hex(f.sender, BC_ID_LEN, v->sender));
            assert(eq_hex(f.payload, f.payload_len, v->payload));
            assert(f.frame_len == strlen(v->unpadded) / 2);
        }
        // every truncation and every single-byte corruption: no crash, no overread (asan)
        size_t len = unhex(v->unpadded, buf);
        for(size_t cut = 0; cut < len; cut++) {
            uint8_t* t = malloc(cut ? cut : 1);
            memcpy(t, buf, cut);
            BcFrame f;
            bc_frame_decode(t, cut, &f);
            free(t);
        }
        for(size_t pos = 0; pos < len; pos++) {
            uint8_t* t = malloc(len);
            memcpy(t, buf, len);
            t[pos] ^= 0xFF;
            BcFrame f;
            bc_frame_decode(t, len, &f);
            free(t);
        }
        printf("frame %s ok\n", v->name);
    }
}

static void announces(void) {
    uint8_t buf[512];
    for(size_t i = 0; i < sizeof(vec_announces) / sizeof(vec_announces[0]); i++) {
        const VecAnnounce* v = &vec_announces[i];
        size_t len = unhex(v->encoded, buf);
        BcAnnounce a;
        assert(bc_announce_parse(buf, len, &a));
        assert(a.nick_len == strlen(v->nickname) && memcmp(a.nick, v->nickname, a.nick_len) == 0);
        assert(eq_hex(a.noise_key, BC_KEY_LEN, v->noise_key));
        assert(eq_hex(a.signing_key, BC_KEY_LEN, v->signing_key));
        // truncated value invalidates the whole announce
        assert(!bc_announce_parse(buf, len - 1, &a) || len - 1 < 2);
        printf("announce %s ok\n", v->name);
    }
}

// slices after the 13-byte fragment header concatenate to the inner frame
static void fragments(void) {
    uint8_t joined[512], buf[512];
    size_t n = 0;
    for(size_t i = 0; i < sizeof(vec_fragment_payloads) / sizeof(vec_fragment_payloads[0]); i++) {
        size_t len = unhex(vec_fragment_payloads[i], buf);
        assert(len > 13 && buf[12] == BC_TYPE_MESSAGE);
        assert((size_t)((buf[8] << 8) | buf[9]) == i);
        memcpy(&joined[n], &buf[13], len - 13);
        n += len - 13;
    }
    assert(eq_hex(joined, n, vec_fragment_inner));
    BcFrame f;
    assert(bc_frame_decode(joined, n, &f) && f.type == BC_TYPE_MESSAGE);

    // reassembly: in order completes, a gap or a foreign fragment does not
    static BcAssembly a;
    size_t count = sizeof(vec_fragment_payloads) / sizeof(vec_fragment_payloads[0]);
    uint8_t frags[8][256];
    BcFrame ff[8];
    for(size_t i = 0; i < count; i++) {
        memset(&ff[i], 0, sizeof(ff[i]));
        ff[i].type = BC_TYPE_FRAGMENT;
        ff[i].sender = f.sender;
        ff[i].payload = frags[i];
        ff[i].payload_len = unhex(vec_fragment_payloads[i], frags[i]);
    }
    for(size_t i = 0; i < count; i++) {
        size_t len = bc_fragment_add(&a, &ff[i]);
        assert(i + 1 < count ? len == 0 : eq_hex(a.buf, len, vec_fragment_inner));
    }
    for(size_t i = 0; i < count; i++) {
        if(i != 1) assert(bc_fragment_add(&a, &ff[i]) == 0); // fragment 1 missing
    }
    uint8_t other[8] = {9};
    for(size_t i = 0; i < count; i++) {
        BcFrame g = ff[i];
        if(i == count - 1) g.sender = other;
        assert(bc_fragment_add(&a, &g) == 0);
    }
    puts("fragmentation layout + reassembly ok");
}

// rfc 1951 blocks: stored (official vectors), fixed huffman (PROTOCOL.md 7), dynamic (python zlib)
static const char* const huff_fixed = "2bc94855c84d2dce50c82c56282d50c84b4d2c5228018ae5e517956428a42796a45a2b14a5e624562a1495e6e565e6a52b24e6e428a496a582d87a60a5e46b0700";
static const char* const huff_fixed_text = "the mesh is up near the north gate; relay running all evening. the mesh is up near the north gate; relay running all evening.";
static const char* const huff_dyn = "d5cc490ec2300c85e1abf80015629e9648dd710927751297d409755a86d313b805bba74fbf9ee162031648338d70b9b6672881c045ceb9429f58f427036968a046ec981450244d62499b3a3b6071114bf598c47f5b454fba00f3c7efcbd57ab3dded0fc7131adb91f381fb5b1c24e5fba8659a1fcfd7fb03";
static const char* const huff_dyn_text = "bitchat over BLE: the flipper joins the mesh, verifies announces, and inflates long messages. bitchat over BLE: the flipper joins the mesh, verifies announces, and inflates long messages. bitchat over BLE: the flipper joins the mesh, verifies announces, and inflates long messages. 0123456789abcdefghijklmnopqrstuvwxyz";

static void inflate(void) {
    static uint8_t in[BUF], out[BUF];
    const char* streams[2][2] = {{huff_fixed, huff_fixed_text}, {huff_dyn, huff_dyn_text}};
    for(int k = 0; k < 2; k++) {
        size_t len = unhex(streams[k][0], in), want = strlen(streams[k][1]);
        assert(bc_inflate(in, len, out, want, sizeof(out)) && memcmp(out, streams[k][1], want) == 0);
        assert(!bc_inflate(in, len, out, want + 1, sizeof(out))); // stream ends short of the size
        assert(!bc_inflate(in, len / 2, out, want, sizeof(out))); // truncated
        assert(!bc_inflate(in, len, out, want, want - 1)); // does not fit
    }
    for(size_t i = 0; i < sizeof(vec_signed) / sizeof(vec_signed[0]); i++) {
        size_t len = unhex(vec_signed[i].wire, in);
        BcFrame f;
        assert(bc_frame_decode(in, len, &f));
        if(!(f.flags & BC_FLAG_COMPRESSED)) continue;
        assert(bc_inflate(f.payload, f.payload_len, out, f.original_size, sizeof(out)));
        assert(memcmp(out, vec_signed[i].text, f.original_size) == 0);
    }
    // fuzz: mutated streams must fail or succeed without touching memory outside the buffers (asan)
    srand(1);
    for(int round = 0; round < 1000000; round++) {
        size_t len = unhex(streams[round & 1][0], in), want = strlen(streams[round & 1][1]);
        if(round % 10 == 0) { // random garbage, random claimed size
            for(size_t i = 0; i < len; i++) in[i] = (uint8_t)rand();
            want = 1 + rand() % 400;
        }
        for(int m = rand() % 4; m >= 0; m--) in[rand() % len] ^= (uint8_t)(1 << (rand() % 8));
        uint8_t* exact = malloc(want); // exact size, so asan sees any overrun
        bc_inflate(in, len, exact, want, want);
        free(exact);
    }
    puts("inflate fixed, dynamic, stored, fuzz ok");
}

static void keys(void) {
    uint8_t pub[32], id[8], seed[32], sk[64], epub[32];
    unhex(vec_peer_pub, pub);
    bc_peer_id(pub, id);
    assert(eq_hex(id, 8, vec_peer_id));
    // the 42.. seed must derive the vector key: proves SHA-512 Ed25519, not Monocypher's BLAKE2b default
    unhex(vec_signing_seed, seed);
    crypto_ed25519_key_pair(sk, epub, seed);
    assert(eq_hex(epub, 32, vec_signing_pub));
    uint8_t msg[3] = {1, 2, 3}, sig[64];
    crypto_ed25519_sign(sig, sk, msg, sizeof(msg));
    assert(crypto_ed25519_check(sig, epub, msg, sizeof(msg)) == 0);
    puts("peer id, ed25519 key derivation, sign/verify ok");
}

static void signing(void) {
    static uint8_t in[BUF], out[BUF];
    for(size_t i = 0; i < sizeof(vec_signing_blocks) / sizeof(vec_signing_blocks[0]); i++) {
        size_t n = vec_signing_blocks[i].in, target = vec_signing_blocks[i].target;
        size_t want = (target - n >= 1 && target - n <= 255) ? target : n;
        assert(bc_signing_preimage(in, n, out, sizeof(out)) == want);
    }
    uint8_t pub[32];
    unhex(vec_signing_pub, pub);
    for(size_t i = 0; i < sizeof(vec_signed) / sizeof(vec_signed[0]); i++) {
        const VecSigned* v = &vec_signed[i];
        const char* forms[2] = {v->wire, v->relayed};
        for(int k = 0; k < 2; k++) {
            size_t len = unhex(forms[k], in);
            BcFrame f;
            assert(bc_frame_decode(in, len, &f) && f.signature);
            size_t plen = bc_signing_preimage(in, f.frame_len - BC_SIG_LEN, out, sizeof(out));
            assert(eq_hex(out, plen, v->preimage));
            assert(eq_hex(f.signature, BC_SIG_LEN, v->signature));
            assert(bc_frame_verify(in, &f, pub));
            in[f.frame_len - BC_SIG_LEN - 1] ^= 1; // last payload byte
            assert(!bc_frame_verify(in, &f, pub));
        }
        printf("signed %s ok\n", v->name);
    }
}

// every announce verifies against its own key with a matching peer id, every message against
// the key its sender announced
static void captures(const char* path) {
    FILE* fp = fopen(path, "r");
    assert(fp);
    static char line[BUF * 2 + 32];
    static uint8_t raw[BUF];
    uint8_t ids[8][8], keys[8][32];
    size_t known = 0, ann = 0, msg = 0;
    while(fgets(line, sizeof(line), fp)) {
        char* hex = strchr(line, ' ');
        assert(hex);
        hex[1 + strcspn(hex + 1, "\r\n")] = 0;
        size_t len = unhex(hex + 1, raw);
        BcFrame f;
        assert(bc_frame_decode(raw, len, &f));
        if(f.type == BC_TYPE_ANNOUNCE) {
            BcAnnounce a;
            uint8_t id[8];
            assert(bc_announce_parse(f.payload, f.payload_len, &a));
            bc_peer_id(a.noise_key, id);
            assert(memcmp(id, f.sender, 8) == 0);
            assert(bc_frame_verify(raw, &f, a.signing_key));
            size_t k = 0;
            while(k < known && memcmp(ids[k], f.sender, 8) != 0) k++;
            if(k == known) {
                assert(known < 8);
                memcpy(ids[known], f.sender, 8);
                memcpy(keys[known++], a.signing_key, 32);
            }
            ann++;
        } else if(f.type == BC_TYPE_MESSAGE) {
            size_t k = 0;
            while(k < known && memcmp(ids[k], f.sender, 8) != 0) k++;
            assert(k < known && bc_frame_verify(raw, &f, keys[k]));
            msg++;
        }
    }
    fclose(fp);
    assert(ann && msg);
    printf("captures: %zu announces, %zu messages from %zu peers verified\n", ann, msg, known);
}

// what the Flipper sends must decode, verify and match the vectors byte for byte (up to the signature)
static void tx(void) {
    uint8_t seed[32], sk[64], pub[32], noise[32], sender[8], payload[256], frame[BUF], want[BUF];
    unhex(vec_signing_seed, seed);
    crypto_ed25519_key_pair(sk, pub, seed);
    unhex(vec_peer_pub, noise);
    unhex("1122334455667788", sender);

    const VecAnnounce* va = &vec_announces[0]; // minimal
    size_t plen = bc_announce_build(va->nickname, strlen(va->nickname), noise, pub, payload);
    assert(eq_hex(payload, plen, va->encoded));

    const VecFrame* vf = &vec_frames[0]; // v1_public_message, unsigned in the vectors
    size_t wlen = unhex(vf->unpadded, want);
    size_t len = bc_frame_build(vf->type, vf->ts, sender, (const uint8_t*)"hello mesh", 10, sk, frame, sizeof(frame));
    assert(len == wlen + BC_SIG_LEN);
    assert(memcmp(frame, want, 11) == 0 && frame[11] == BC_FLAG_SIGNATURE);
    assert(memcmp(&frame[12], &want[12], wlen - 12) == 0);
    BcFrame f;
    assert(bc_frame_decode(frame, len, &f) && f.ttl == 7 && f.signature);
    assert(bc_frame_verify(frame, &f, pub));

    len = bc_frame_build(BC_TYPE_ANNOUNCE, vf->ts, sender, payload, plen, sk, frame, sizeof(frame));
    BcAnnounce a;
    assert(bc_frame_decode(frame, len, &f) && bc_announce_parse(f.payload, f.payload_len, &a));
    assert(bc_frame_verify(frame, &f, a.signing_key));
    assert(bc_frame_build(BC_TYPE_MESSAGE, 0, sender, payload, plen, sk, frame, 100) == 0); // too small
    puts("tx announce + message ok");
}

int main(int argc, char** argv) {
    frames();
    announces();
    fragments();
    inflate();
    keys();
    signing();
    tx();
    if(argc > 1) captures(argv[1]);
    puts("proto_test ok");
    return 0;
}
