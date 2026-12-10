# Pure-stdlib reference of bitchat's Noise XX usage, checked against bitchat's
# NoiseTestVectors.json, then used to derive a bitchat-specific worked example.
import hashlib, hmac, json, struct, sys

P = 2**255 - 19

def clamp(k):
    k = bytearray(k); k[0] &= 248; k[31] &= 127; k[31] |= 64; return bytes(k)

def x25519(k, u):
    k = int.from_bytes(clamp(k), 'little')
    u = int.from_bytes(u, 'little') & ((1 << 255) - 1)
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap: x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A = (x2 + z2) % P; AA = A * A % P; B = (x2 - z2) % P; BB = B * B % P
        E = (AA - BB) % P; C = (x3 + z3) % P; D = (x3 - z3) % P
        DA = D * A % P; CB = C * B % P
        x3 = (DA + CB) ** 2 % P; z3 = x1 * (DA - CB) ** 2 % P
        x2 = AA * BB % P; z2 = E * (AA + 121665 * E) % P
    if swap: x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, 'little')

def pub(k): return x25519(k, (9).to_bytes(32, 'little'))

def rotl(v, c): return ((v << c) & 0xffffffff) | (v >> (32 - c))

def chacha_block(key, counter, nonce):
    s = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574] + list(struct.unpack('<8I', key)) + [counter] + list(struct.unpack('<3I', nonce))
    w = s[:]
    def qr(a, b, c, d):
        w[a] = (w[a] + w[b]) & 0xffffffff; w[d] = rotl(w[d] ^ w[a], 16)
        w[c] = (w[c] + w[d]) & 0xffffffff; w[b] = rotl(w[b] ^ w[c], 12)
        w[a] = (w[a] + w[b]) & 0xffffffff; w[d] = rotl(w[d] ^ w[a], 8)
        w[c] = (w[c] + w[d]) & 0xffffffff; w[b] = rotl(w[b] ^ w[c], 7)
    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack('<16I', *[(w[i] + s[i]) & 0xffffffff for i in range(16)])

def chacha20(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha_block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)

def poly1305(key, msg):
    r = int.from_bytes(key[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:], 'little'); acc = 0; p = (1 << 130) - 5
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b'\x01', 'little')) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, 'little')

def pad16(b): return b'\x00' * (-len(b) % 16)

def aead_seal(key, nonce, pt, ad):
    otk = chacha_block(key, 0, nonce)[:32]
    ct = chacha20(key, 1, nonce, pt)
    mac = poly1305(otk, ad + pad16(ad) + ct + pad16(ct) + struct.pack('<QQ', len(ad), len(ct)))
    return ct + mac

def aead_open(key, nonce, ctt, ad):
    ct, tag = ctt[:-16], ctt[-16:]
    otk = chacha_block(key, 0, nonce)[:32]
    mac = poly1305(otk, ad + pad16(ad) + ct + pad16(ct) + struct.pack('<QQ', len(ad), len(ct)))
    assert hmac.compare_digest(mac, tag), 'bad tag'
    return chacha20(key, 1, nonce, ct)

def noise_nonce(n): return b'\x00' * 4 + struct.pack('<Q', n)   # NoiseProtocol.swift:243-252

def hkdf(ck, ikm, n):
    t = hmac.new(ck, ikm, hashlib.sha256).digest(); out = []; prev = b''
    for i in range(1, n + 1):
        prev = hmac.new(t, prev + bytes([i]), hashlib.sha256).digest(); out.append(prev)
    return out

class Sym:
    def __init__(s, name):
        nb = name.encode(); s.h = nb + b'\x00' * (32 - len(nb)) if len(nb) <= 32 else hashlib.sha256(nb).digest()
        s.ck = s.h; s.k = None; s.n = 0
    def mix_hash(s, d): s.h = hashlib.sha256(s.h + d).digest()
    def mix_key(s, ikm): s.ck, s.k = hkdf(s.ck, ikm, 2); s.n = 0
    def enc(s, pt):
        if s.k is None: s.mix_hash(pt); return pt
        c = aead_seal(s.k, noise_nonce(s.n), pt, s.h); s.n += 1; s.mix_hash(c); return c
    def dec(s, c):
        if s.k is None: s.mix_hash(c); return c
        p = aead_open(s.k, noise_nonce(s.n), c, s.h); s.n += 1; s.mix_hash(c); return p
    def split(s): return hkdf(s.ck, b'', 2)

def xx(i_s, i_e, r_s, r_e, prologue=b'', payloads=(b'', b'', b'')):
    """Returns (msgs, init_send_key, resp_send_key, handshake_hash)."""
    name = 'Noise_XX_25519_ChaChaPoly_SHA256'
    I, R = Sym(name), Sym(name)
    I.mix_hash(prologue); R.mix_hash(prologue)
    # -> e
    m1 = pub(i_e); I.mix_hash(m1); m1 += I.enc(payloads[0])
    R.mix_hash(m1[:32]); assert R.dec(m1[32:]) == payloads[0]
    # <- e, ee, s, es
    m2 = pub(r_e); R.mix_hash(m2); R.mix_key(x25519(r_e, pub(i_e)))
    m2 += R.enc(pub(r_s)); R.mix_key(x25519(r_s, pub(i_e))); m2 += R.enc(payloads[1])
    I.mix_hash(m2[:32]); I.mix_key(x25519(i_e, m2[:32]))
    rs = I.dec(m2[32:80]); assert rs == pub(r_s); I.mix_key(x25519(i_e, rs)); assert I.dec(m2[80:]) == payloads[1]
    # -> s, se
    m3 = I.enc(pub(i_s)); I.mix_key(x25519(i_s, m2[:32])); m3 += I.enc(payloads[2])
    is_ = R.dec(m3[:48]); assert is_ == pub(i_s); R.mix_key(x25519(r_e, is_)); assert R.dec(m3[48:]) == payloads[2]
    assert I.h == R.h
    k1, k2 = I.split(); assert (k1, k2) == tuple(R.split())
    return (m1, m2, m3), k1, k2, I.h

def check_official(path):
    vecs = json.load(open(path))
    for v in vecs:
        u = bytes.fromhex
        msgs = v['messages']
        (m1, m2, m3), k1, k2, h = xx(u(v['init_static']), u(v['init_ephemeral']), u(v['resp_static']), u(v['resp_ephemeral']),
                                    u(v['init_prologue']), [u(msgs[i]['payload']) for i in range(3)])
        assert [m1.hex(), m2.hex(), m3.hex()] == [msgs[i]['ciphertext'] for i in range(3)]
        if 'handshake_hash' in v: assert h.hex() == v['handshake_hash']
        n = {0: 0, 1: 0}
        for i, m in enumerate(msgs[3:]):
            key = k2 if i % 2 == 0 else k1   # responder sends first (NoiseProtocolTests.swift:871-881)
            side = i % 2
            assert aead_seal(key, noise_nonce(n[side]), u(m['payload']), b'').hex() == m['ciphertext']
            n[side] += 1
    print('official vectors OK:', len(vecs))

# bitchat transport: [4-byte BE nonce][ChaChaPoly(ct||tag)], AD empty (NoiseProtocol.swift:254-289)
def bc_encrypt(key, n, pt): return struct.pack('>I', n) + aead_seal(key, noise_nonce(n), pt, b'')
def bc_decrypt(key, blob): n = struct.unpack('>I', blob[:4])[0]; return n, aead_open(key, noise_nonce(n), blob[4:], b'')

def frame_v1(ptype, sender, recipient, ts, payload, ttl=7):
    flags = 0x01  # hasRecipient, no signature, not compressed
    return bytes([1, ptype, ttl]) + struct.pack('>Q', ts) + bytes([flags]) + struct.pack('>H', len(payload)) + sender + recipient + payload

def pkcs7_wire(frame):
    for b in range(256, 2049, 256):
        if len(frame) <= b:
            p = b - len(frame)
            return frame + bytes([p]) * p if 1 <= p <= 255 else frame
    return frame

if __name__ == '__main__':
    check_official(sys.argv[1])
    ios_s, ios_e = b'\x11' * 32, b'\x22' * 32       # synthetic
    flp_s, flp_e = b'\x33' * 32, b'\x44' * 32
    ios_id = hashlib.sha256(pub(ios_s)).digest()[:8]
    flp_id = hashlib.sha256(pub(flp_s)).digest()[:8]
    ts = 1764460800000
    (m1, m2, m3), k1, k2, h = xx(ios_s, ios_e, flp_s, flp_e)   # iOS initiator, Flipper responder
    print('ios_static_pub', pub(ios_s).hex(), 'ios_peerID', ios_id.hex())
    print('flp_static_pub', pub(flp_s).hex(), 'flp_peerID', flp_id.hex())
    print('ios_eph_pub', pub(ios_e).hex(), 'flp_eph_pub', pub(flp_e).hex())
    print('msg1', len(m1), m1.hex()); print('msg2', len(m2), m2.hex()); print('msg3', len(m3), m3.hex())
    print('handshake_hash', h.hex()); print('k1 (initiator->responder)', k1.hex()); print('k2 (responder->initiator)', k2.hex())
    f1 = frame_v1(0x10, ios_id, flp_id, ts, m1)
    print('frame msg1 unpadded', len(f1), f1.hex()); print('frame msg1 wire(padded)', len(pkcs7_wire(f1)))
    f2 = frame_v1(0x10, flp_id, ios_id, ts + 100, m2); print('frame msg2', len(f2), f2.hex())
    f3 = frame_v1(0x10, ios_id, flp_id, ts + 200, m3); print('frame msg3', len(f3), f3.hex())
    mid, text = b'msg-vec-0001', 'hi from flipper'.encode()
    pt = bytes([0x01, 0x00, len(mid)]) + mid + bytes([0x01, len(text)]) + text
    print('dm plaintext', len(pt), pt.hex())
    blob = bc_encrypt(k2, 0, pt)          # Flipper is responder -> sends with k2, nonce 0
    print('dm payload', len(blob), blob.hex())
    assert bc_decrypt(k2, blob) == (0, pt)
    fd = frame_v1(0x11, flp_id, ios_id, ts + 1000, blob); print('dm frame', len(fd), fd.hex())
    ack = bytes([0x03]) + mid
    ablob = bc_encrypt(k1, 0, ack)        # iOS initiator -> sends with k1, nonce 0
    print('ack plaintext', ack.hex()); print('ack payload', len(ablob), ablob.hex())
    fa = frame_v1(0x11, ios_id, flp_id, ts + 1100, ablob); print('ack frame', len(fa), fa.hex(), 'wire', len(pkcs7_wire(fa)))
