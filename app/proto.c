#include "proto.h"
#include "lib/monocypher/monocypher-ed25519.h"
#include "lib/uzlib/uzlib.h"

#include <stdlib.h>
#include <string.h>

static uint32_t be(const uint8_t* p, size_t n) {
    uint32_t v = 0;
    for(size_t i = 0; i < n; i++) v = (v << 8) | p[i];
    return v;
}

// mirrors BinaryProtocol.decodeCore: the frame must be consumed exactly
static bool decode_exact(const uint8_t* b, size_t len, BcFrame* f) {
    if(len < 14 + BC_ID_LEN) return false;
    uint8_t version = b[0];
    if(version != 1 && version != 2) return false;
    size_t len_field = version == 2 ? 4 : 2;
    size_t off = 12 + len_field;
    if(len < off + BC_ID_LEN) return false;

    memset(f, 0, sizeof(*f));
    f->version = version;
    f->type = b[1];
    f->ttl = b[2];
    f->timestamp = ((uint64_t)be(&b[3], 4) << 32) | be(&b[7], 4);
    f->flags = b[11];
    uint32_t payload_len = be(&b[12], len_field);

    f->sender = &b[off];
    off += BC_ID_LEN;
    if(f->flags & BC_FLAG_RECIPIENT) {
        if(len - off < BC_ID_LEN) return false;
        f->recipient = &b[off];
        off += BC_ID_LEN;
    }
    if(version == 2 && (f->flags & BC_FLAG_ROUTE)) {
        if(off >= len) return false;
        f->route_count = b[off++];
        if((len - off) / BC_ID_LEN < f->route_count) return false;
        f->route = &b[off];
        off += (size_t)f->route_count * BC_ID_LEN;
    }
    if(payload_len > len - off) return false;
    if(f->flags & BC_FLAG_COMPRESSED) {
        // payload_len includes the original-size prefix
        if(payload_len <= len_field) return false;
        f->original_size = be(&b[off], len_field);
        f->payload = &b[off + len_field];
        f->payload_len = payload_len - len_field;
    } else {
        f->payload = &b[off];
        f->payload_len = payload_len;
    }
    off += payload_len;
    if(f->flags & BC_FLAG_SIGNATURE) {
        if(len - off < BC_SIG_LEN) return false;
        f->signature = &b[off];
        off += BC_SIG_LEN;
    }
    f->frame_len = off;
    return off == len;
}

bool bc_frame_decode(const uint8_t* buf, size_t len, BcFrame* out) {
    if(decode_exact(buf, len, out)) return true;
    if(len == 0) return false;
    // MessagePadding.unpad: last byte L, the last L bytes all equal L
    uint8_t pad = buf[len - 1];
    if(pad == 0 || pad > len) return false;
    for(size_t i = len - pad; i < len; i++) {
        if(buf[i] != pad) return false;
    }
    return decode_exact(buf, len - pad, out);
}

bool bc_announce_parse(const uint8_t* p, size_t len, BcAnnounce* out) {
    memset(out, 0, sizeof(*out));
    bool nick = false;
    // fewer than 2 trailing bytes are ignored (TLVCoding)
    for(size_t i = 0; i + 2 <= len;) {
        uint8_t tag = p[i], vlen = p[i + 1];
        const uint8_t* v = &p[i + 2];
        if(vlen > len - i - 2) return false; // truncated value invalidates the announce
        if(tag == 0x01) {
            out->nick = v;
            out->nick_len = vlen;
            nick = true;
        } else if(tag == 0x02 && vlen == BC_KEY_LEN) {
            out->noise_key = v;
        } else if(tag == 0x03 && vlen == BC_KEY_LEN) {
            out->signing_key = v;
        }
        i += 2 + vlen;
    }
    // ponytail: wrong-length keys count as missing, iOS would fail verify on them anyway
    return nick && out->noise_key && out->signing_key;
}

const char* bc_type_name(uint8_t type) {
    switch(type) {
    case BC_TYPE_ANNOUNCE:
        return "ANN";
    case BC_TYPE_MESSAGE:
        return "MSG";
    case BC_TYPE_LEAVE:
        return "LEAVE";
    case BC_TYPE_NOISE_HS:
        return "NOISE-HS";
    case BC_TYPE_NOISE_ENC:
        return "NOISE";
    case BC_TYPE_FRAGMENT:
        return "FRAG";
    case BC_TYPE_REQUEST_SYNC:
        return "SYNC";
    case BC_TYPE_PREKEY_BUNDLE:
        return "PREKEY";
    default:
        return "?";
    }
}

void bc_peer_id(const uint8_t noise_pub[BC_KEY_LEN], uint8_t out[BC_ID_LEN]) {
    uint8_t h[32];
    bc_sha256(noise_pub, BC_KEY_LEN, h);
    memcpy(out, h, BC_ID_LEN);
}

// MessagePadding.signingBlockSize: the bucket is picked with +16, the pad is target - n
static size_t signing_block_size(size_t n) {
    static const size_t blocks[] = {256, 512, 1024, 2048};
    for(size_t i = 0; i < 4; i++) {
        if(n + 16 <= blocks[i]) return blocks[i];
    }
    return n;
}

size_t bc_signing_preimage(const uint8_t* unsigned_enc, size_t n, uint8_t* out, size_t cap) {
    if(n < 12) return 0;
    size_t target = signing_block_size(n);
    size_t pad = target - n;
    size_t total = (pad >= 1 && pad <= 255) ? target : n;
    if(total > cap) return 0;
    memcpy(out, unsigned_enc, n);
    out[2] = 0; // ttl changes on relay
    out[11] &= (uint8_t)~(BC_FLAG_SIGNATURE | BC_FLAG_RSR);
    memset(&out[n], (uint8_t)pad, total - n);
    return total;
}

bool bc_frame_verify(const uint8_t* raw, const BcFrame* f, const uint8_t key[BC_KEY_LEN]) {
    if(!f->signature) return false;
    size_t n = f->frame_len - BC_SIG_LEN;
    size_t cap = signing_block_size(n);
    uint8_t* pre = malloc(cap); // up to 2 KB: keep it off small stacks
    if(!pre) return false;
    size_t len = bc_signing_preimage(raw, n, pre, cap);
    bool ok = len && crypto_ed25519_check(f->signature, key, pre, len) == 0;
    free(pre);
    return ok;
}

size_t bc_announce_build(
    const char* nick,
    size_t nick_len,
    const uint8_t noise_pub[BC_KEY_LEN],
    const uint8_t sign_pub[BC_KEY_LEN],
    uint8_t* out) {
    if(nick_len > 255) nick_len = 255;
    uint8_t* p = out;
    *p++ = 0x01;
    *p++ = (uint8_t)nick_len;
    memcpy(p, nick, nick_len);
    p += nick_len;
    *p++ = 0x02;
    *p++ = BC_KEY_LEN;
    memcpy(p, noise_pub, BC_KEY_LEN);
    p += BC_KEY_LEN;
    *p++ = 0x03;
    *p++ = BC_KEY_LEN;
    memcpy(p, sign_pub, BC_KEY_LEN);
    p += BC_KEY_LEN;
    return p - out;
}

size_t bc_frame_build(
    uint8_t type,
    uint64_t timestamp_ms,
    const uint8_t sender[BC_ID_LEN],
    const uint8_t* payload,
    size_t payload_len,
    const uint8_t sign_sk[64],
    uint8_t* out,
    size_t cap) {
    size_t n = 14 + BC_ID_LEN + payload_len;
    if(payload_len > 0xFFFF || n + BC_SIG_LEN > cap) return 0;
    out[0] = 1;
    out[1] = type;
    out[2] = 7;
    for(int i = 0; i < 8; i++) out[3 + i] = (uint8_t)(timestamp_ms >> (56 - 8 * i));
    out[11] = 0; // flags: the preimage is the unsigned encoding
    out[12] = (uint8_t)(payload_len >> 8);
    out[13] = (uint8_t)payload_len;
    memcpy(&out[14], sender, BC_ID_LEN);
    memcpy(&out[14 + BC_ID_LEN], payload, payload_len);

    size_t pcap = signing_block_size(n);
    uint8_t* pre = malloc(pcap);
    if(!pre) return 0;
    size_t plen = bc_signing_preimage(out, n, pre, pcap);
    if(plen) crypto_ed25519_sign(&out[n], sign_sk, pre, plen);
    free(pre);
    if(!plen) return 0;
    out[11] = BC_FLAG_SIGNATURE;
    return n + BC_SIG_LEN;
}

bool bc_inflate(const uint8_t* src, size_t len, uint8_t* dst, size_t expect, size_t cap) {
    if(expect == 0 || expect > cap) return false;
    struct uzlib_uncomp* d = malloc(sizeof(*d)); // ~1.3 KB of huffman trees
    if(!d) return false;
    memset(d, 0, sizeof(*d));
    uzlib_init();
    uzlib_uncompress_init(d, NULL, 0); // whole output in memory: back references stay inside dst
    d->source = src;
    d->source_limit = src + len;
    d->source_read_cb = NULL;
    d->dest_start = d->dest = dst;
    d->dest_limit = dst + expect;
    int r;
    do {
        r = uzlib_uncompress(d);
    } while(r == TINF_OK && d->dest < d->dest_limit);
    // exactly expect bytes. a stream with more stays unread: uzlib writes its first byte before it
    // checks dest_limit, so calling it again on a full buffer would overrun it (asan found that)
    bool ok = d->dest == d->dest_limit;
    free(d);
    return ok;
}

size_t bc_fragment_add(BcAssembly* a, const BcFrame* f) {
    if(f->payload_len < 14) return 0; // header + at least one byte of slice
    const uint8_t* p = f->payload;
    uint16_t index = (uint16_t)be(&p[8], 2), total = (uint16_t)be(&p[10], 2);
    uint8_t type = p[12];
    const uint8_t* slice = &p[13];
    size_t slice_len = f->payload_len - 13;
    if(total == 0 || index >= total || type == BC_TYPE_FRAGMENT) return 0;

    bool same = a->active && memcmp(a->sender, f->sender, BC_ID_LEN) == 0 &&
                memcmp(a->id, p, 8) == 0;
    if(index == 0) {
        // ponytail: one assembly at a time, a new fragment 0 replaces it. keep a few if relays
        // ever interleave fragmented frames from several senders
        a->active = true;
        memcpy(a->sender, f->sender, BC_ID_LEN);
        memcpy(a->id, p, 8);
        a->total = total;
        a->type = type;
        a->next = 0;
        a->len = 0;
    } else if(!same || index != a->next || total != a->total || type != a->type) {
        if(same) a->active = false; // a gap: this frame cannot complete any more
        return 0;
    }
    if(slice_len > BC_ASM_MAX - a->len) {
        a->active = false;
        return 0;
    }
    memcpy(&a->buf[a->len], slice, slice_len);
    a->len += slice_len;
    if(++a->next < a->total) return 0;
    a->active = false;
    return a->len;
}
