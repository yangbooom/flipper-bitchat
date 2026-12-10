#include "dm.h"
#include "lib/monocypher/monocypher.h"

#include <string.h>

int bc_dm_handshake(
    BcDm* dm,
    const uint8_t s_sk[32],
    const uint8_t e_sk[32],
    const uint8_t sender[BC_ID_LEN],
    const uint8_t* msg,
    size_t len,
    uint8_t* out,
    size_t cap) {
    uint8_t none[1];
    if(len == 32) {
        // a fresh msg1 always restarts: iOS also uses it to rekey and after reconnects (12.2)
        crypto_wipe(dm, sizeof(*dm));
        memcpy(dm->peer, sender, BC_ID_LEN);
        bc_noise_init(&dm->hs, false, s_sk, e_sk, NULL, 0);
        if(bc_noise_read(&dm->hs, msg, len, none, 0) != 0) return -1;
        size_t n = bc_noise_write(&dm->hs, NULL, 0, out, cap);
        if(!n) return -1;
        dm->state = BcDmWaitMsg3;
        return (int)n;
    }
    if(len != 64 || dm->state != BcDmWaitMsg3 || memcmp(dm->peer, sender, BC_ID_LEN) != 0)
        return -1;
    if(bc_noise_read(&dm->hs, msg, len, none, 0) != 0) {
        dm->state = BcDmNone;
        return -1;
    }
    // the static key must be the one behind the sender's peer id (12.1)
    uint8_t id[BC_ID_LEN];
    bc_peer_id(dm->hs.rs, id);
    if(memcmp(id, sender, BC_ID_LEN) != 0 || !bc_noise_split(&dm->hs, &dm->tx, &dm->rx)) {
        dm->state = BcDmNone;
        return -1;
    }
    dm->rx_top = dm->rx_seen = 0;
    dm->state = BcDmReady;
    return 0;
}

// ponytail: a 64-message window, iOS keeps 1024. enough for one link that rarely reorders
static bool replay_ok(const BcDm* dm, uint64_t n) {
    if(n >= dm->rx_top) return true;
    uint64_t back = dm->rx_top - 1 - n;
    return back < 64 && !(dm->rx_seen >> back & 1);
}

static void replay_mark(BcDm* dm, uint64_t n) {
    if(n >= dm->rx_top) {
        uint64_t shift = n + 1 - dm->rx_top;
        dm->rx_seen = shift >= 64 ? 0 : dm->rx_seen << shift;
        dm->rx_seen |= 1;
        dm->rx_top = n + 1;
    } else {
        dm->rx_seen |= 1ull << (dm->rx_top - 1 - n);
    }
}

int bc_dm_open(BcDm* dm, const uint8_t* in, size_t len, uint8_t* out, size_t cap) {
    if(dm->state != BcDmReady || len < 4 + BC_NOISE_TAG || len - 4 - BC_NOISE_TAG > cap) return -1;
    uint64_t n = (uint32_t)in[0] << 24 | (uint32_t)in[1] << 16 | (uint32_t)in[2] << 8 | in[3];
    if(!replay_ok(dm, n)) return -1;
    if(!bc_noise_open(&dm->rx, n, NULL, 0, in + 4, len - 4, out)) return -1;
    replay_mark(dm, n);
    return (int)(len - 4 - BC_NOISE_TAG);
}

size_t bc_dm_seal(BcDm* dm, const uint8_t* in, size_t len, uint8_t* out, size_t cap) {
    if(dm->state != BcDmReady || len + 4 + BC_NOISE_TAG > cap || dm->tx.n > 0xFFFFFFFFu) return 0;
    uint32_t n = (uint32_t)dm->tx.n++;
    out[0] = n >> 24;
    out[1] = n >> 16;
    out[2] = n >> 8;
    out[3] = n;
    bc_noise_seal(&dm->tx, n, NULL, 0, in, len, out + 4);
    return len + 4 + BC_NOISE_TAG;
}

size_t bc_dm_message(const char* id, const char* text, uint8_t* out, size_t cap) {
    size_t il = strlen(id), tl = strlen(text);
    if(il == 0 || il > 255 || tl > 255 || 5 + il + tl > cap) return 0;
    uint8_t* p = out;
    *p++ = BC_DM_PRIVATE;
    *p++ = 0x00;
    *p++ = (uint8_t)il;
    memcpy(p, id, il);
    p += il;
    *p++ = 0x01;
    *p++ = (uint8_t)tl;
    memcpy(p, text, tl);
    p += tl;
    return p - out;
}

bool bc_dm_parse(
    const uint8_t* body,
    size_t len,
    const uint8_t** id,
    size_t* id_len,
    const uint8_t** text,
    size_t* text_len) {
    *id = *text = NULL;
    for(size_t off = 0; off < len;) {
        if(len - off < 2) return false;
        uint8_t tag = body[off], l = body[off + 1];
        if(len - off - 2 < l) return false;
        const uint8_t** slot = tag == 0x00 ? id : tag == 0x01 ? text : NULL;
        if(!slot || *slot) return false; // unknown or duplicate tag: iOS rejects these too
        *slot = &body[off + 2];
        *(tag == 0x00 ? id_len : text_len) = l;
        off += 2 + l;
    }
    return *id && *text && *id_len;
}

size_t bc_frame_build_directed(
    uint8_t type,
    uint64_t timestamp_ms,
    const uint8_t sender[BC_ID_LEN],
    const uint8_t recipient[BC_ID_LEN],
    const uint8_t* payload,
    size_t len,
    uint8_t* out,
    size_t cap) {
    size_t n = 14 + 2 * BC_ID_LEN + len;
    if(len > 0xFFFF || n > cap) return 0;
    out[0] = 1;
    out[1] = type;
    out[2] = 7;
    for(int i = 0; i < 8; i++) out[3 + i] = (uint8_t)(timestamp_ms >> (56 - 8 * i));
    out[11] = BC_FLAG_RECIPIENT;
    out[12] = (uint8_t)(len >> 8);
    out[13] = (uint8_t)len;
    memcpy(&out[14], sender, BC_ID_LEN);
    memcpy(&out[14 + BC_ID_LEN], recipient, BC_ID_LEN);
    memcpy(&out[14 + 2 * BC_ID_LEN], payload, len);
    return n;
}
