#pragma once
// pure adv-data parsing, no furi: compiled on the host by tools/adv_test.c
#include <stdint.h>
#include <string.h>

#define AD_UUID128_INCOMPLETE 0x06
#define AD_UUID128_COMPLETE   0x07

// F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5C (mainnet), little-endian as it sits in adv data.
// testnet (DEBUG builds of the app) differs only in byte 0: 0x5A
static const uint8_t bitchat_uuid_le[16] = {
    0x5C, 0x4B, 0x3A, 0x2C, 0x1D, 0x8E, 0x3F, 0x9B,
    0x5A, 0x4C, 0x9E, 0x4A, 0x2D, 0x5E, 0x7B, 0xF4};

// 0 = not bitchat, 1 = mainnet, 2 = testnet
static inline int bitchat_net(const uint8_t* ad, uint8_t len) {
    for(uint8_t i = 0; i + 1 < len;) {
        uint8_t field_len = ad[i];
        if(field_len == 0 || i + 1 + field_len > len) break;
        uint8_t type = ad[i + 1];
        if(type == AD_UUID128_COMPLETE || type == AD_UUID128_INCOMPLETE) {
            for(uint8_t u = i + 2; u + 16 <= i + 1 + field_len; u += 16) {
                if(memcmp(&ad[u + 1], &bitchat_uuid_le[1], 15) != 0) continue;
                if(ad[u] == 0x5C) return 1;
                if(ad[u] == 0x5A) return 2;
            }
        }
        i += 1 + field_len;
    }
    return 0;
}

