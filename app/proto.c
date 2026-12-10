#include "proto.h"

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
