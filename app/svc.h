#pragma once
// bitchat GATT server: advertises the service uuid, takes the phone's writes (PROTOCOL.md section 8)
#include <furi.h>
#include <furi_ble/profile_interface.h>

// one write is one frame, at most ATT MTU - 3 (Flipper max MTU 414)
#define BC_RX_MAX 512

typedef enum {
    BcSvcEventFrame, // data/len: one complete write
    BcSvcEventSubscribed, // len: 1 notify on, 0 off
    BcSvcEventMtu, // len: negotiated ATT MTU
} BcSvcEventType;

/** runs on the ble event thread: copy what you need, return fast. conn: the link it came on */
typedef void (*BcSvcCallback)(
    BcSvcEventType type,
    uint16_t conn,
    const uint8_t* data,
    size_t len,
    void* ctx);

typedef struct {
    BcSvcCallback callback;
    void* context;
} BcProfileParams;

extern const FuriHalBleProfileTemplate* const bc_profile;

/** notifies one frame to the subscribed phone, split into back-to-back notifications of at most
 * MTU - 3 bytes: iOS reassembles them from the header length (PROTOCOL.md 8). call it from one thread */
bool bc_profile_send(FuriHalBleProfileBase* profile, const uint8_t* frame, size_t len);
