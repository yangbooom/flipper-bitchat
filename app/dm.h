#pragma once
// private chat with one peer over Noise XX, as iOS bitchat does it (PROTOCOL.md 12).
// the Flipper only responds: iOS initiates when its user opens the chat.
#include "noise.h"
#include "proto.h"

#define BC_NOISE_HANDSHAKE 0x10
#define BC_NOISE_ENCRYPTED 0x11
#define BC_DM_PRIVATE      0x01
#define BC_DM_READ         0x02
#define BC_DM_DELIVERED    0x03

typedef enum {
    BcDmNone,
    BcDmWaitMsg3,
    BcDmReady,
} BcDmState;

// ponytail: one session, the phone in front of the Flipper. a msg1 from anyone replaces it
typedef struct {
    BcDmState state;
    uint8_t peer[BC_ID_LEN];
    BcNoiseHs hs;
    BcNoiseCipher tx, rx;
    uint64_t rx_top; // highest nonce received + 1 (0: none yet)
    uint64_t rx_seen; // bit i: nonce rx_top - 1 - i was received
} BcDm;

/** a 0x10 payload from sender. msg1 (32 B) starts a new session as responder with ephemeral e_sk
 * and writes msg2 to out (returns its length). msg3 (64 B) completes it (returns 0, state Ready).
 * returns -1 when the message is refused */
int bc_dm_handshake(
    BcDm* dm,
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
