#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

// Indexed by history row. Clear the entry whenever the row is recycled.
typedef struct {
    uint8_t uuid[16];
    bool pending;
} BcDelivery;

static inline bool bc_delivery_ack(BcDelivery* entry, const uint8_t* id, size_t len) {
    if(!entry->pending || len != 36) return false;
    const char* hex = "0123456789ABCDEF";
    size_t j = 0;
    for(size_t i = 0; i < 16; i++) {
        if((i == 4 || i == 6 || i == 8 || i == 10) && id[j++] != '-') return false;
        uint8_t b = entry->uuid[i];
        if(id[j++] != hex[b >> 4] || id[j++] != hex[b & 15]) return false;
    }
    entry->pending = false;
    return true;
}
