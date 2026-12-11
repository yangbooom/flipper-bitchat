#pragma once
// the second link of a relay: the Flipper connects out to another bitchat device as a GATT
// client (central), beside the phone connected to its own GATT server. needs the full BLE stack.
#include <furi.h>

#define BC_LINK_RX_MAX 512

typedef enum {
    BcLinkIdle,
    BcLinkScanning,
    BcLinkConnecting,
    BcLinkSetup, // mtu, characteristic, notifications
    BcLinkUp,
} BcLinkState;

typedef struct BcLink BcLink;

/** a frame notified by the peer, or len 0 when the link went down. runs on the ble event thread:
 * copy what you need, return fast */
typedef void (*BcLinkCallback)(const uint8_t* frame, size_t len, void* ctx);

BcLink* bc_link_alloc(BcLinkCallback callback, void* ctx);
void bc_link_free(BcLink* link);

/** call every 50 ms from the app thread: scans, connects, sets up, retries */
void bc_link_tick(BcLink* link);

BcLinkState bc_link_state(BcLink* link);

/** the connection handle of the link, 0xFFFF when there is none. the peer may also write to our
 * own gatt server over it: those frames came on this link too */
uint16_t bc_link_conn(BcLink* link);

/** writes one frame without response, split at MTU - 3 (iOS joins the chunks). app thread only */
bool bc_link_send(BcLink* link, const uint8_t* frame, size_t len);

/** hangs up. avoid: skip this device for a few minutes (it turned out to be the phone that is
 * already connected to us) */
void bc_link_drop(BcLink* link, bool avoid);
