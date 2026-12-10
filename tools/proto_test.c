// host check for app/proto.c against bitchat's official vectors (tools/vectors.h).
// cc -Wall -Wextra -fsanitize=address,undefined -I app app/proto.c tools/proto_test.c -o /tmp/proto_test && /tmp/proto_test
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "proto.h"
#include "vectors.h"

static size_t unhex(const char* s, uint8_t* out) {
    size_t n = strlen(s) / 2;
    for(size_t i = 0; i < n; i++) sscanf(&s[i * 2], "%2hhx", &out[i]);
    return n;
}

static bool eq_hex(const uint8_t* p, size_t len, const char* hex) {
    uint8_t buf[512];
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
    puts("fragmentation layout ok");
}

int main(void) {
    frames();
    announces();
    fragments();
    puts("proto_test ok");
    return 0;
}
