// Noise_XX_25519_ChaChaPoly_SHA256 against the cacophony vector (tools/noise_vector.h).
// cc -Wall -Wextra -fsanitize=address,undefined -I app -I tools app/noise.c app/lib/monocypher/monocypher.c \
//   tools/noise_test.c -o /tmp/noise_test && /tmp/noise_test
#include <CommonCrypto/CommonDigest.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "noise.h"
#include "noise_vector.h"
#include "lib/monocypher/monocypher.h"

void bc_sha256_2(const uint8_t* a, size_t alen, const uint8_t* b, size_t blen, uint8_t out[32]) {
    CC_SHA256_CTX c;
    CC_SHA256_Init(&c);
    CC_SHA256_Update(&c, a, (CC_LONG)alen);
    if(blen) CC_SHA256_Update(&c, b, (CC_LONG)blen);
    CC_SHA256_Final(out, &c);
}

static size_t unhex(const char* s, uint8_t* out) {
    size_t n = strlen(s) / 2;
    for(size_t i = 0; i < n; i++) sscanf(&s[2 * i], "%2hhx", &out[i]);
    return n;
}

int main(void) {
    uint8_t is[32], ie[32], rsk[32], re[32], pro[64], buf[512], pay[512], want[512];
    unhex(v_init_static, is);
    unhex(v_init_ephemeral, ie);
    unhex(v_resp_static, rsk);
    unhex(v_resp_ephemeral, re);
    size_t plen = unhex(v_prologue, pro);
    BcNoiseHs i, r;
    bc_noise_init(&i, true, is, ie, pro, plen);
    bc_noise_init(&r, false, rsk, re, pro, plen);
    BcNoiseCipher isend, irecv, rsend, rrecv;
    for(size_t m = 0; m < sizeof(v_msgs) / sizeof(v_msgs[0]); m++) {
        size_t pl = unhex(v_msgs[m].payload, pay), wl = unhex(v_msgs[m].ciphertext, want);
        bool from_i = m % 2 == 0;
        size_t len;
        if(m < 3) {
            len = bc_noise_write(from_i ? &i : &r, pay, pl, buf, sizeof(buf));
            assert(len == wl && memcmp(buf, want, wl) == 0);
            uint8_t got[512];
            assert(bc_noise_read(from_i ? &r : &i, buf, len, got, sizeof(got)) == (int)pl);
            assert(memcmp(got, pay, pl) == 0);
            if(m == 2) {
                assert(memcmp(i.h, r.h, 32) == 0);
                assert(bc_noise_split(&i, &isend, &irecv) && bc_noise_split(&r, &rsend, &rrecv));
                uint8_t hh[32];
                unhex(v_handshake_hash, hh);
                assert(memcmp(i.h, hh, 32) == 0);
                assert(memcmp(i.rs, r.s_pk, 32) == 0 && memcmp(r.rs, i.s_pk, 32) == 0);
            }
        } else {
            BcNoiseCipher* s = from_i ? &isend : &rsend;
            BcNoiseCipher* rc = from_i ? &rrecv : &irecv;
            bc_noise_seal(s, s->n++, NULL, 0, pay, pl, buf);
            assert(pl + 16 == wl && memcmp(buf, want, wl) == 0);
            uint8_t got[512];
            assert(bc_noise_open(rc, rc->n, NULL, 0, buf, wl, got) && memcmp(got, pay, pl) == 0);
            buf[0] ^= 1;
            assert(!bc_noise_open(rc, rc->n, NULL, 0, buf, wl, got));
            rc->n++;
        }
        printf("message %zu ok\n", m);
    }
    // a tampered message 2 kills the handshake
    bc_noise_init(&i, true, is, ie, pro, plen);
    bc_noise_init(&r, false, rsk, re, pro, plen);
    size_t len = bc_noise_write(&i, NULL, 0, buf, sizeof(buf));
    assert(bc_noise_read(&r, buf, len, pay, sizeof(pay)) == 0);
    len = bc_noise_write(&r, NULL, 0, buf, sizeof(buf));
    buf[40] ^= 1;
    assert(bc_noise_read(&i, buf, len, pay, sizeof(pay)) == -1);
    assert(!bc_noise_my_turn(&i) && bc_noise_write(&i, NULL, 0, buf, sizeof(buf)) == 0);
    assert(bc_noise_read(&i, buf, 10, pay, sizeof(pay)) == -1); // short
    puts("noise_test ok");
    return 0;
}
