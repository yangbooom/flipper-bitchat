#pragma once
// own bitchat identity, kept across runs (iOS pins the signing key to the peer id, PROTOCOL.md 2)
#include <storage/storage.h>
#include "proto.h"

typedef struct {
    uint8_t noise_sk[BC_KEY_LEN];
    uint8_t noise_pk[BC_KEY_LEN];
    uint8_t sign_sk[64]; // monocypher layout: seed || public key
    uint8_t sign_pk[BC_KEY_LEN];
    uint8_t peer_id[BC_ID_LEN];
    bool created; // generated on this run
} BcIdentity;

/** loads the identity from the app data dir, or creates one. false only if it cannot be stored */
bool bc_identity_load(Storage* storage, BcIdentity* id);

/** offset of the phone's UTC clock from the Flipper RTC, in seconds. the RTC holds local time */
typedef struct {
    int32_t offset_s;
    bool known;
} BcClock;

void bc_clock_load(Storage* storage, BcClock* clock);
/** learns the offset from a received frame timestamp, saves it when it moved by more than 10 s */
void bc_clock_learn(Storage* storage, BcClock* clock, uint64_t frame_ts_ms);
uint64_t bc_clock_now_ms(const BcClock* clock);
