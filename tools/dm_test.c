// private chat (PROTOCOL.md 12) against the derived walk-through in 12.8, with an iOS-side
// initiator built from app/noise.c.
// Run with ./tools/test.sh
#include "digest.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "dm.h"
#include "session.h"
#include "delivery.h"
#include "lib/monocypher/monocypher.h"

void bc_sha256(const uint8_t* d, size_t n, uint8_t out[32]) {
    CC_SHA256(d, (CC_LONG)n, out);
}
void bc_sha256_2(const uint8_t* a, size_t alen, const uint8_t* b, size_t blen, uint8_t out[32]) {
    CC_SHA256_CTX c;
    CC_SHA256_Init(&c);
    CC_SHA256_Update(&c, a, (CC_LONG)alen);
    if(blen) CC_SHA256_Update(&c, b, (CC_LONG)blen);
    CC_SHA256_Final(out, &c);
}

static size_t unhex(const char* s, uint8_t* out) {
    size_t n = 0;
    for(; *s && s[1]; s += 2) {
        while(*s == ' ') s++;
        sscanf(s, "%2hhx", &out[n++]);
    }
    return n;
}

static bool eq(const uint8_t* a, size_t n, const char* hex) {
    uint8_t b[512];
    return unhex(hex, b) == n && memcmp(a, b, n) == 0;
}

#define TS 0x0000019ad20f2800ull

int main(void) {
    uint8_t ios_s[32], ios_e[32], flp_s[32], flp_e[32], ios_id[8], flp_id[8], pub[32];
    memset(ios_s, 0x11, 32);
    memset(ios_e, 0x22, 32);
    memset(flp_s, 0x33, 32);
    memset(flp_e, 0x44, 32);
    BcNoiseHs ios;
    bc_noise_init(&ios, true, ios_s, ios_e, NULL, 0);
    bc_peer_id(ios.s_pk, ios_id);
    assert(eq(ios_id, 8, "d19bf3f082782c87"));
    crypto_x25519_public_key(pub, flp_s);
    bc_peer_id(pub, flp_id);
    assert(eq(flp_id, 8, "19bd195f8fa9ecb9"));

    uint8_t m1[64], m2[128], m3[128], none[1];
    size_t l1 = bc_noise_write(&ios, NULL, 0, m1, sizeof(m1));
    assert(eq(m1, l1, "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20"));
    static BcDm slots[2];
    BcDm* dmp = bc_dm_slot(slots, 2, ios_id, true);
    assert(dmp == &slots[0] && bc_dm_slot(slots, 2, ios_id, false) == NULL); // not used until msg1
    #define dm (*dmp)
    int l2 = bc_dm_handshake(&dm, flp_id, flp_s, flp_e, ios_id, m1, l1, m2, sizeof(m2));
    assert(l2 == 96 && dm.state == BcDmWaitMsg3 && !dm.ready);
    assert(eq(m2, 96, "ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b"
                      "5cda1c2d8029877d73fad62823946ccd0c5da35c129100f43d33a59cf19ea8fc"
                      "dcc0e3e57a6099ef8d8c471633442810a99edb7da3ca516b038ed0156b450aa1"));
    uint8_t frame[256];
    size_t fl = bc_frame_build_directed(BC_NOISE_HANDSHAKE, TS + 100, flp_id, ios_id, m2, 96, frame, sizeof(frame));
    assert(fl == 126 && eq(frame, 30, "0110070000019ad20f2864010060 19bd195f8fa9ecb9 d19bf3f082782c87"));
    assert(bc_noise_read(&ios, m2, 96, none, 0) == 0);
    size_t l3 = bc_noise_write(&ios, NULL, 0, m3, sizeof(m3));
    assert(eq(m3, l3, "f4e4988e97bdcbf0f799d02dd2242624bda72d200e97e322c4f723213896a31e"
                      "b29e17e6915bc06de3d67746da5395fe08bd7194f8e61f2eca7b0de2e0dfa87d"));
    // a msg3 claiming another sender is refused, then the real one completes
    static BcDm other;
    other = dm;
    uint8_t wrong[8] = {1};
    assert(bc_dm_handshake(&other, flp_id, flp_s, flp_e, wrong, m3, l3, NULL, 0) == -1);
    memcpy(other.peer, wrong, 8); // a msg3 from another peer id fails the static key check
    assert(bc_dm_handshake(&other, flp_id, flp_s, flp_e, wrong, m3, l3, NULL, 0) == -1 && !other.ready);
    assert(bc_dm_handshake(&dm, flp_id, flp_s, flp_e, ios_id, m3, l3, NULL, 0) == 0);
    assert(dm.ready && dm.state == BcDmNone && dm.gen == 1);
    assert(bc_dm_slot(slots, 2, ios_id, false) == dmp);
    // another peer gets the free slot, then the table is full: a working session is never evicted
    BcDm* b = bc_dm_slot(slots, 2, wrong, true);
    assert(b == &slots[1]);
    b->state = BcDmWaitMsg2;
    uint8_t third[8] = {2};
    assert(bc_dm_slot(slots, 2, third, true) == NULL); // not a handshake we started
    b->state = BcDmWaitMsg3;
    assert(bc_dm_slot(slots, 2, third, true) == b); // their unfinished one is
    b->ready = true;
    uint8_t fourth[8] = {3};
    assert(bc_dm_slot(slots, 2, fourth, true) == NULL);
    // a forged msg1 in ios's name starts a handshake but keeps the keys until it completes
    BcDm saved = dm;
    assert(bc_dm_handshake(&dm, flp_id, flp_s, flp_e, ios_id, m1, l1, m2, sizeof(m2)) == 96);
    assert(dm.ready && memcmp(dm.rx.k, saved.rx.k, 32) == 0);
    BcDm rekey = dm;
    assert(!bc_session_sent(&rekey, false, 1));
    assert(rekey.ready && rekey.state == BcDmNone && !memcmp(saved.rx.k, rekey.rx.k, 32));
    assert(bc_session_sent(&dm, true, 1));
    bc_session_expire(&dm, 11, 10);
    assert(dm.ready && dm.state == BcDmNone && !memcmp(saved.tx.k, dm.tx.k, 32));
    dm = saved;
    assert(eq(dm.rx.k, 32, "141399b149034c671cc52b0ec1fcb71262d7ad66908d693bebe61b7b96344a35"));
    assert(eq(dm.tx.k, 32, "60527cc7e2d79cdaddd51660085b843ccd6f6c53947fc6c3cf13a11b0eb9af74"));

    // flipper -> ios private message
    uint8_t pt[300], ct[400];
    size_t pl = bc_dm_message("msg-vec-0001", "hi from flipper", pt, sizeof(pt));
    assert(eq(pt, pl, "01000c6d73672d7665632d30303031010f68692066726f6d20666c6970706572"));
    size_t cl = bc_dm_seal(&dm, pt, pl, ct, sizeof(ct));
    fl = bc_frame_build_directed(BC_NOISE_ENCRYPTED, TS + 1000, flp_id, ios_id, ct, cl, frame, sizeof(frame));
    assert(eq(frame, fl, "0111070000019ad20f2be8010034 19bd195f8fa9ecb9 d19bf3f082782c87 00000000"
                         "799e0025d98101ecd53264a70ad3dd47661279fbcf4efc464f0e3e24348d3dc4"
                         "de67412ea731d12a6c9473f485e4a78c"));
    const uint8_t *id, *text;
    size_t il, tl;
    assert(bc_dm_parse(pt + 1, pl - 1, &id, &il, &text, &tl) && tl == 15 && memcmp(text, "hi from flipper", 15) == 0);

    // ios -> flipper delivered ack, decoded from the frame bytes
    uint8_t ack[128];
    size_t al = unhex("0111070000019ad20f2c4c010021 d19bf3f082782c87 19bd195f8fa9ecb9 00000000"
                      "242bcbc7ac0db4f469d3ef87ede431e13a179fc0e4ff87bcccb7173edc", ack);
    BcFrame f;
    assert(bc_frame_decode(ack, al, &f) && f.type == BC_NOISE_ENCRYPTED && f.recipient);
    assert(memcmp(f.recipient, flp_id, 8) == 0 && memcmp(f.sender, ios_id, 8) == 0);
    uint8_t out[128];
    int ol = bc_dm_open(&dm, f.payload, f.payload_len, out, sizeof(out));
    assert(ol == 13 && eq(out, 13, "036d73672d7665632d30303031"));
    assert(bc_dm_open(&dm, f.payload, f.payload_len, out, sizeof(out)) == -1); // replay

    // parser refuses unknown and duplicate tags, missing id
    uint8_t bad1[] = {0x00, 1, 'a', 0x02, 1, 'b'}, bad2[] = {0x00, 1, 'a', 0x00, 1, 'b'}, bad3[] = {0x01, 1, 'x'};
    assert(!bc_dm_parse(bad1, sizeof(bad1), &id, &il, &text, &tl));
    assert(!bc_dm_parse(bad2, sizeof(bad2), &id, &il, &text, &tl));
    assert(!bc_dm_parse(bad3, sizeof(bad3), &id, &il, &text, &tl));
    // the flipper initiates, an iOS responder answers (no official vector: a round trip)
    static BcDm fi;
    memcpy(fi.peer, ios_id, 8);
    BcNoiseHs ir;
    uint8_t ir_e[32];
    memset(ir_e, 0x55, 32);
    size_t n1 = bc_dm_initiate(&fi, flp_s, flp_e, ios_id, m1, 32); // exactly msg1, as the app passes
    assert(n1 == 32 && fi.state == BcDmWaitMsg2);
    BcDm failed = fi;
    assert(!bc_session_sent(&failed, false, 0));
    assert(bc_dm_slot(&failed, 1, wrong, true) == &failed);
    failed = fi;
    assert(bc_session_sent(&failed, true, UINT32_MAX - 5));
    bc_session_expire(&failed, 3, 10);
    assert(failed.state == BcDmWaitMsg2);
    bc_session_expire(&failed, 4, 10);
    assert(failed.state == BcDmNone);
    bc_noise_init(&ir, false, ios_s, ir_e, NULL, 0);
    assert(bc_noise_read(&ir, m1, n1, none, 0) == 0);
    size_t n2 = bc_noise_write(&ir, NULL, 0, m2, sizeof(m2));
    assert(n2 == 96);
    assert(bc_dm_handshake(&fi, flp_id, flp_s, flp_e, wrong, m2, n2, m3, sizeof(m3)) == -1); // not its peer
    assert(fi.state == BcDmWaitMsg2);
    int n3 = bc_dm_handshake(&fi, flp_id, flp_s, flp_e, ios_id, m2, n2, m3, 64);
    assert(n3 == 64 && fi.ready && fi.gen == 1);
    failed = fi;
    assert(!bc_session_sent(&failed, false, 0));
    assert(!failed.ready && failed.state == BcDmNone);
    BcDelivery entry = {.pending = true};
    const uint8_t old[] = "00000000-0000-0000-0000-000000000000";
    entry.uuid[0] = 1;
    assert(!bc_delivery_ack(&entry, old, 36));
    entry.uuid[0] = 0;
    assert(bc_delivery_ack(&entry, old, 36));
    assert(!bc_delivery_ack(&entry, old, 36));
    assert(bc_noise_read(&ir, m3, n3, none, 0) == 0);
    BcNoiseCipher ir_tx, ir_rx;
    assert(bc_noise_split(&ir, &ir_tx, &ir_rx));
    cl = bc_dm_seal(&fi, pt, pl, ct, sizeof(ct)); // flipper sends with k1 now
    uint8_t back[300];
    assert(bc_noise_open(&ir_rx, 0, NULL, 0, ct + 4, cl - 4, back) && memcmp(back, pt, pl) == 0);

    // crossed msg1s: flp_id (19bd..) < ios_id (d19b..), so the flipper ignores iOS's msg1
    bc_dm_initiate(&fi, flp_s, flp_e, ios_id, m1, sizeof(m1));
    BcNoiseHs ii;
    bc_noise_init(&ii, true, ios_s, ios_e, NULL, 0);
    size_t x1 = bc_noise_write(&ii, NULL, 0, m2, sizeof(m2));
    assert(bc_dm_handshake(&fi, flp_id, flp_s, flp_e, ios_id, m2, x1, m3, sizeof(m3)) == 0);
    assert(fi.state == BcDmWaitMsg2);
    // with the ids the other way round the flipper gives up its attempt and responds
    uint8_t high[8] = {0xff};
    assert(bc_dm_handshake(&fi, high, flp_s, flp_e, ios_id, m2, x1, m3, sizeof(m3)) == 96);
    assert(fi.state == BcDmWaitMsg3);
    puts("dm_test ok");
    return 0;
}
