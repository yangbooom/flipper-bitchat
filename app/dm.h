#pragma once
// private chat with one peer over Noise XX, as iOS bitchat does it (PROTOCOL.md 12).
// either side may initiate; crossed msg1s resolve like iOS: the lower peer id stays initiator.
#include "noise.h"
#include "proto.h"

#define BC_NOISE_HANDSHAKE 0x10
#define BC_NOISE_ENCRYPTED 0x11
#define BC_DM_PRIVATE      0x01
#define BC_DM_READ         0x02
#define BC_DM_DELIVERED    0x03

typedef enum {
    BcDmNone,
    BcDmWaitMsg2, // we initiated
    BcDmWaitMsg3, // they initiated
} BcDmState;

// one per peer. a handshake runs beside the transport keys and replaces them only once it is
// complete and authenticated, so a forged msg1 cannot tear down a working session
typedef struct {
    uint8_t peer[BC_ID_LEN];
    BcDmState state; // handshake in progress
    uint32_t started; // tick of last handshake transmission
    BcNoiseHs hs;
    bool ready; // tx/rx hold transport keys
    uint32_t gen; // counts completed handshakes
    BcNoiseCipher tx, rx;
    uint64_t rx_top; // highest nonce received + 1 (0: none yet)
    uint64_t rx_seen; // bit i: nonce rx_top - 1 - i was received
} BcDm;

/** the slot of peer, or with create a free one (else one where their handshake never completed).
 * NULL when none: a peer with keys, or a handshake we started, is never evicted */
BcDm* bc_dm_slot(BcDm* dms, size_t n, const uint8_t peer[BC_ID_LEN], bool create);

/** starts a handshake to peer as initiator: msg1 (32 B) to out. returns its length, 0 on failure */
size_t bc_dm_initiate(
    BcDm* dm,
    const uint8_t s_sk[32],
    const uint8_t e_sk[32],
    const uint8_t peer[BC_ID_LEN],
    uint8_t* out,
    size_t cap);

/** a 0x10 payload from sender, for the slot of sender. returns the length of the reply written
 * to out, 0 when nothing is to be sent, -1 when refused. transport keys are kept until a
 * handshake completes (gen then increments).
 * msg1 (32 B): new handshake as responder with ephemeral e_sk, replies msg2. while our own msg1
 *   to the same peer is pending, it is ignored if our peer id (me) is the lower one.
 * msg2 (96 B, we initiated): replies msg3, complete.
 * msg3 (64 B, they initiated): complete. */
int bc_dm_handshake(
    BcDm* dm,
    const uint8_t me[BC_ID_LEN],
    const uint8_t s_sk[32],
    const uint8_t e_sk[32],
    const uint8_t sender[BC_ID_LEN],
    const uint8_t* msg,
    size_t len,
    uint8_t* out,
    size_t cap);

/** a 0x11 payload: BE32 nonce || ciphertext || tag. returns the plaintext length, -1 if it does
 * not open or is a replay */
int bc_dm_open(BcDm* dm, const uint8_t* in, size_t len, uint8_t* out, size_t cap);

/** plaintext to a 0x11 payload, len + 20 bytes */
size_t bc_dm_seal(BcDm* dm, const uint8_t* in, size_t len, uint8_t* out, size_t cap);

/** privateMessage plaintext: 01 | 00 len id | 01 len text. text <= 255 B, id <= 255 B */
size_t bc_dm_message(const char* id, const char* text, uint8_t* out, size_t cap);

/** parses a privateMessage body (after the type byte). false on an unknown or duplicate tag */
bool bc_dm_parse(
    const uint8_t* body,
    size_t len,
    const uint8_t** id,
    size_t* id_len,
    const uint8_t** text,
    size_t* text_len);

/** a directed, unsigned v1 frame (TTL 7, flags 0x01), as iOS frames 0x10 and 0x11 */
size_t bc_frame_build_directed(
    uint8_t type,
    uint64_t timestamp_ms,
    const uint8_t sender[BC_ID_LEN],
    const uint8_t recipient[BC_ID_LEN],
    const uint8_t* payload,
    size_t len,
    uint8_t* out,
    size_t cap);
