#include "link.h"
#include "adv.h"

#include <furi_ble/event_dispatcher.h>
#include <furi_hal_bt.h>
#include <string.h>

#define TAG "bitchat"

// raw hci/aci, as flipper-ble-scanner drives its central link (furi_hal_bt_hci_command)
#define OP_DISCONNECT        0x0406
#define OP_CREATE_CONNECTION 0xFC9C
#define OP_TERMINATE_GAP     0xFC9D
#define OP_SET_EVENT_MASK    0xFD0A
#define OP_EXCHANGE_MTU      0xFD0B
#define OP_DISC_CHAR_BY_UUID 0xFD16
#define OP_DISC_ALL_DESCS    0xFD17
#define OP_WRITE_CHAR_DESC   0xFD21
#define OP_WRITE_NO_RESP     0xFD23
#define GAP_DIRECT_CONN_PROC 0x40

#define EVT_DISCONN_COMPLETE 0x05
#define EVT_LE_META          0x3E
#define EVT_VENDOR           0xFF
#define LE_CONN_COMPLETE     0x01
#define LE_ADV_REPORT        0x02
#define LE_CONN_UPDATE       0x03
#define LE_DATA_LEN_CHANGE   0x07
#define LE_ENH_CONN_COMPLETE 0x0A
#define LE_PHY_UPDATE        0x0C
#define ROLE_CENTRAL         0x00
#define ADV_IND              0x00

#define ACI_MTU_RESP         0x0C03
#define ACI_FIND_INFO_RESP   0x0C04
#define ACI_ERROR_RESP       0x0C11
#define ACI_NOTIFICATION     0x0C0F
#define ACI_PROC_COMPLETE    0x0C10
#define ACI_CHAR_BY_UUID     0x0C12
#define ACI_NOTIFICATION_EXT 0x0C1F

// every gatt event but the *_EXT ones: what the stack gives everyone else. the notification EXT
// variant carries values over 251 B (MTU 414), it replaces the plain one while we run
#define GATT_EVENTS_DEFAULT  0x0007FFFFu
#define GATT_NOTIFICATION_EXT 0x00400000u

#define NO_HANDLE   0xFFFF
#define STEP_MS     10000 // scan, connect and setup each get this long
#define RETRY_MS    15000
#define AVOID_MS    (5 * 60 * 1000)
#define CHUNK_MAX   240 // aci write value limit is about 250
#define AVOID_SLOTS 4

// bitchat characteristic A1B2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C5D, little-endian
static const uint8_t char_uuid[16] = {
    0x5D, 0x4C, 0x3B, 0x2A, 0x1F, 0x0E, 0x9D, 0x8C, 0x5B, 0x4A, 0xF6, 0xE5, 0xD4, 0xC3, 0xB2, 0xA1};

struct BcLink {
    FuriMutex* mutex;
    GapSvcEventHandler* handler;
    BcLinkCallback callback;
    void* ctx;
    volatile BcLinkState state;
    uint32_t since; // tick the state began
    uint32_t retry_at;
    uint16_t conn;
    uint16_t mtu;
    uint16_t value_handle;
    uint16_t cccd;
    bool descs_done; // a characteristic declaration ended the descriptor list
    uint8_t setup_step; // 0 mtu, 1 characteristic, 2 descriptors, 3 cccd
    volatile bool proc_done; // the last gatt procedure ended
    volatile uint8_t proc_error;
    bool found;
    uint8_t addr_type;
    uint8_t addr[6];
    struct {
        uint8_t addr[6];
        uint32_t until;
    } avoid[AVOID_SLOTS];
    uint8_t avoid_next;
    uint8_t rx[BC_LINK_RX_MAX];
    size_t rx_len;
};

static uint16_t u16(const uint8_t* p) {
    return p[0] | (p[1] << 8);
}

static void put16(uint8_t* p, uint16_t v) {
    p[0] = v & 0xFF;
    p[1] = v >> 8;
}

static void set_state(BcLink* l, BcLinkState s) {
    l->state = s;
    l->since = furi_get_tick();
}

static bool avoided(BcLink* l, const uint8_t* addr) {
    for(size_t i = 0; i < AVOID_SLOTS; i++) {
        if(memcmp(l->avoid[i].addr, addr, 6) == 0 &&
           (int32_t)(l->avoid[i].until - furi_get_tick()) > 0)
            return true;
    }
    return false;
}

// ble event thread. d: num reports, then type, addr type, addr, data len, data, rssi each
static void on_reports(BcLink* l, const uint8_t* d, size_t len) {
    if(len < 1 || l->state != BcLinkScanning || l->found) return;
    size_t off = 1;
    for(uint8_t i = 0; i < d[0] && off + 9 <= len; i++) {
        const uint8_t* r = &d[off];
        size_t data_len = r[8];
        if(off + 10 + data_len > len) break;
        // connectable and advertising the mainnet bitchat service
        if(r[0] == ADV_IND && bitchat_net(&r[9], data_len) == 1 && !avoided(l, &r[2])) {
            l->addr_type = r[1];
            memcpy(l->addr, &r[2], 6);
            l->found = true;
            return;
        }
        off += 10 + data_len;
    }
}

// d: subevent, then status, handle, role, ... (legacy and enhanced alike)
static BleEventAckStatus on_le_meta(BcLink* l, const uint8_t* d, size_t len) {
    if(d[0] == LE_ADV_REPORT) {
        on_reports(l, &d[1], len - 1);
        return BleEventNotAck; // other scanners may listen too
    }
    if(d[0] == LE_CONN_COMPLETE || d[0] == LE_ENH_CONN_COMPLETE) {
        if(len < 5) return BleEventNotAck;
        if(d[1] != 0) {
            // only our create connection fails: the phone link never does. keep it from gap.c
            if(l->state != BcLinkConnecting) return BleEventNotAck;
            set_state(l, BcLinkIdle);
            l->retry_at = furi_get_tick() + furi_ms_to_ticks(RETRY_MS);
            return BleEventAckFlowEnable;
        }
        if(d[4] != ROLE_CENTRAL) return BleEventNotAck; // the phone's link: gap.c and the bt service
        l->conn = u16(&d[2]);
        l->mtu = 23;
        l->value_handle = l->cccd = 0;
        l->descs_done = false;
        l->proc_error = 0;
        l->setup_step = 0;
        l->proc_done = true;
        set_state(l, BcLinkSetup);
        return BleEventAckFlowEnable;
    }
    // link maintenance of our connection: gap.c would take it for the phone's
    uint16_t handle = NO_HANDLE;
    if(d[0] == LE_DATA_LEN_CHANGE && len >= 3) handle = u16(&d[1]);
    if((d[0] == LE_CONN_UPDATE || d[0] == LE_PHY_UPDATE) && len >= 4) handle = u16(&d[2]);
    return handle != NO_HANDLE && handle == l->conn ? BleEventAckFlowEnable : BleEventNotAck;
}

// d: ecode, connection handle, ...
static BleEventAckStatus on_vendor(BcLink* l, const uint8_t* d, size_t len) {
    if(len < 4 || l->conn == NO_HANDLE || u16(&d[2]) != l->conn) return BleEventNotAck;
    uint16_t ecode = u16(d);
    const uint8_t* e = &d[4];
    size_t elen = len - 4;
    switch(ecode) {
    case ACI_MTU_RESP:
        if(elen >= 2) l->mtu = u16(e);
        break;
    case ACI_CHAR_BY_UUID: // attribute handle, length, properties, value handle, uuid
        if(elen >= 6) l->value_handle = u16(&e[4]);
        break;
    case ACI_FIND_INFO_RESP: // format, length, then handle + uuid16 pairs (format 1)
        if(elen < 2 || e[0] != 1) break;
        for(size_t i = 2; i + 4 <= elen && !l->descs_done; i += 4) {
            uint16_t uuid = u16(&e[i + 2]);
            if(uuid == 0x2803) l->descs_done = true; // the next characteristic
            if(uuid == 0x2902 && !l->cccd) l->cccd = u16(&e[i]);
        }
        break;
    case ACI_ERROR_RESP: // request opcode, handle, error. not found just ends a discovery
        if(elen >= 4 && e[3] != 0x0A) l->proc_error = e[3];
        break;
    case ACI_PROC_COMPLETE:
        if(elen >= 1 && e[0]) l->proc_error = e[0];
        l->proc_done = true;
        break;
    case ACI_NOTIFICATION: // attribute handle, length, value
        if(elen >= 3 && u16(e) == l->value_handle && l->state == BcLinkUp) {
            size_t n = MIN((size_t)e[2], elen - 3);
            l->callback(&e[3], n, l->ctx);
        }
        break;
    case ACI_NOTIFICATION_EXT: { // attribute handle, offset (bit 15: more follow), length, value
        if(elen < 6 || u16(e) != l->value_handle || l->state != BcLinkUp) break;
        uint16_t offset = u16(&e[2]) & 0x7FFF;
        bool more = u16(&e[2]) & 0x8000;
        size_t n = MIN((size_t)u16(&e[4]), elen - 6);
        if(offset == 0) l->rx_len = 0;
        if(offset != l->rx_len || l->rx_len + n > sizeof(l->rx)) {
            l->rx_len = 0;
            break;
        }
        memcpy(&l->rx[l->rx_len], &e[6], n);
        l->rx_len += n;
        if(!more) {
            l->callback(l->rx, l->rx_len, l->ctx);
            l->rx_len = 0;
        }
        break;
    }
    default:
        // server side of the same link (the peer may use our gatt server too): svc.c and the stack
        return BleEventNotAck;
    }
    return BleEventAckFlowEnable;
}

static BleEventAckStatus on_event(void* event, void* context) {
    BcLink* l = context;
    const uint8_t* pckt = event; // type, event code, parameter length, parameters
    const uint8_t* d = &pckt[3];
    size_t len = pckt[2];
    BleEventAckStatus status = BleEventNotAck;
    furi_check(furi_mutex_acquire(l->mutex, FuriWaitForever) == FuriStatusOk);
    if(pckt[1] == EVT_DISCONN_COMPLETE) {
        if(len >= 4 && l->conn != NO_HANDLE && u16(&d[1]) == l->conn) {
            l->conn = NO_HANDLE;
            bool was_up = l->state == BcLinkUp;
            set_state(l, BcLinkIdle);
            l->retry_at = furi_get_tick() + furi_ms_to_ticks(RETRY_MS / 3);
            if(was_up) l->callback(NULL, 0, l->ctx);
            status = BleEventAckFlowEnable;
        }
    } else if(pckt[1] == EVT_LE_META && len >= 1) {
        status = on_le_meta(l, d, len);
    } else if(pckt[1] == EVT_VENDOR && len >= 2) {
        status = on_vendor(l, d, len);
    }
    furi_mutex_release(l->mutex);
    return status;
}

static uint8_t command(uint16_t op, const uint8_t* p, uint8_t len) {
    return furi_hal_bt_hci_command(op, p, len, NULL, 0);
}

static void set_event_mask(uint32_t mask) {
    uint8_t p[4] = {mask, mask >> 8, mask >> 16, mask >> 24};
    command(OP_SET_EVENT_MASK, p, 4);
}

BcLink* bc_link_alloc(BcLinkCallback callback, void* ctx) {
    BcLink* l = malloc(sizeof(BcLink));
    l->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    l->callback = callback;
    l->ctx = ctx;
    l->conn = NO_HANDLE;
    l->retry_at = furi_get_tick();
    set_state(l, BcLinkIdle);
    if(furi_hal_bt_get_radio_stack() != FuriHalBtStackFull) {
        FURI_LOG_W(TAG, "no full ble stack: no relay link");
        l->retry_at = UINT32_MAX / 2; // ponytail: never, until the next start
    }
    set_event_mask(GATT_EVENTS_DEFAULT | GATT_NOTIFICATION_EXT);
    // the newest handler runs first: we see our link's events before svc.c and gap.c do
    l->handler = ble_event_dispatcher_register_svc_handler(on_event, l);
    return l;
}

void bc_link_free(BcLink* link) {
    bc_link_drop(link, false);
    for(int i = 0; i < 20 && link->conn != NO_HANDLE; i++) furi_delay_ms(50);
    if(link->state == BcLinkScanning) furi_hal_bt_stop_scan();
    if(link->state == BcLinkConnecting) {
        uint8_t proc = GAP_DIRECT_CONN_PROC;
        command(OP_TERMINATE_GAP, &proc, 1);
    }
    set_event_mask(GATT_EVENTS_DEFAULT);
    furi_delay_ms(100); // queued events drain before the handler goes
    ble_event_dispatcher_unregister_svc_handler(link->handler);
    furi_mutex_free(link->mutex);
    free(link);
}

BcLinkState bc_link_state(BcLink* link) {
    return link->state;
}

uint16_t bc_link_conn(BcLink* link) {
    return link->conn;
}

static void connect(BcLink* l) {
    uint8_t p[24];
    put16(&p[0], 0x0060); // scan interval 60 ms
    put16(&p[2], 0x0030); // window 30 ms
    p[4] = l->addr_type;
    memcpy(&p[5], l->addr, 6);
    p[11] = 0; // own address public
    put16(&p[12], 0x0018); // connection interval 30..50 ms
    put16(&p[14], 0x0028);
    put16(&p[16], 0); // latency
    put16(&p[18], 500); // supervision timeout 5 s
    put16(&p[20], 0);
    put16(&p[22], 0);
    set_state(l, BcLinkConnecting);
    if(command(OP_CREATE_CONNECTION, p, sizeof(p))) {
        set_state(l, BcLinkIdle);
        l->retry_at = furi_get_tick() + furi_ms_to_ticks(RETRY_MS);
    }
}

// one procedure at a time, each starts when the last one completed
static void setup_step(BcLink* l) {
    uint8_t p[23];
    put16(p, l->conn);
    l->proc_done = false;
    uint8_t status;
    if(l->setup_step == 0) {
        status = command(OP_EXCHANGE_MTU, p, 2);
    } else if(l->setup_step == 1) {
        put16(&p[2], 0x0001);
        put16(&p[4], 0xFFFF);
        p[6] = 0x02; // 128-bit uuid
        memcpy(&p[7], char_uuid, 16);
        status = command(OP_DISC_CHAR_BY_UUID, p, 23);
    } else if(l->setup_step == 2) {
        if(!l->value_handle) {
            FURI_LOG_W(TAG, "link: no bitchat characteristic");
            bc_link_drop(l, true);
            return;
        }
        // macOS puts other descriptors before the cccd
        put16(&p[2], l->value_handle);
        put16(&p[4], 0xFFFF);
        status = command(OP_DISC_ALL_DESCS, p, 6);
    } else {
        if(!l->cccd) {
            FURI_LOG_W(TAG, "link: characteristic cannot notify");
            bc_link_drop(l, true);
            return;
        }
        put16(&p[2], l->cccd);
        p[4] = 2;
        put16(&p[5], 0x0001); // notifications on
        status = command(OP_WRITE_CHAR_DESC, p, 7);
    }
    if(status) {
        FURI_LOG_W(TAG, "link: setup step %u failed %02X", l->setup_step, status);
        bc_link_drop(l, false);
        return;
    }
    l->setup_step++;
}

void bc_link_tick(BcLink* link) {
    BcLink* l = link;
    uint32_t now = furi_get_tick();
    bool expired = now - l->since > furi_ms_to_ticks(STEP_MS);
    switch(l->state) {
    case BcLinkIdle:
        if((int32_t)(now - l->retry_at) < 0) break;
        l->found = false;
        // passive: the service uuid is in the advertisement itself
        if(furi_hal_bt_start_scan(0x0060, 0x0030, false) == 0) {
            set_state(l, BcLinkScanning);
        } else {
            l->retry_at = now + furi_ms_to_ticks(RETRY_MS);
        }
        break;
    case BcLinkScanning:
        if(l->found || expired) furi_hal_bt_stop_scan();
        if(l->found) {
            connect(l);
        } else if(expired) {
            set_state(l, BcLinkIdle);
            l->retry_at = now + furi_ms_to_ticks(RETRY_MS);
        }
        break;
    case BcLinkConnecting:
        if(expired) {
            uint8_t proc = GAP_DIRECT_CONN_PROC;
            command(OP_TERMINATE_GAP, &proc, 1);
            set_state(l, BcLinkIdle);
            l->retry_at = now + furi_ms_to_ticks(RETRY_MS);
        }
        break;
    case BcLinkSetup:
        if(expired) {
            FURI_LOG_W(TAG, "link: setup timed out at step %u", l->setup_step);
            bc_link_drop(l, false);
        } else if(l->proc_done && l->proc_error) {
            FURI_LOG_W(TAG, "link: setup step %u failed, att error %02X", l->setup_step, l->proc_error);
            bc_link_drop(l, false);
        } else if(l->proc_done && l->setup_step < 4) {
            setup_step(l);
        } else if(l->proc_done) {
            FURI_LOG_I(TAG, "link: up, mtu %u", l->mtu);
            set_state(l, BcLinkUp);
        }
        break;
    case BcLinkUp:
        break;
    }
}

bool bc_link_send(BcLink* link, const uint8_t* frame, size_t len) {
    if(link->state != BcLinkUp) return false;
    size_t step = MIN((size_t)MAX(link->mtu, 23) - 3, (size_t)CHUNK_MAX);
    uint8_t p[5 + CHUNK_MAX];
    put16(p, link->conn);
    put16(&p[2], link->value_handle);
    for(size_t off = 0; off < len; off += step) {
        size_t n = MIN(step, len - off);
        p[4] = n;
        memcpy(&p[5], &frame[off], n);
        uint8_t status = 1;
        // out of tx buffers: give the radio a few connection events
        for(int i = 0; i < 20 && (status = command(OP_WRITE_NO_RESP, p, 5 + n)); i++)
            furi_delay_ms(10);
        if(status) return false;
    }
    return true;
}

void bc_link_drop(BcLink* link, bool avoid) {
    if(avoid) {
        memcpy(link->avoid[link->avoid_next].addr, link->addr, 6);
        link->avoid[link->avoid_next].until = furi_get_tick() + furi_ms_to_ticks(AVOID_MS);
        link->avoid_next = (link->avoid_next + 1) % AVOID_SLOTS;
    }
    if(link->conn == NO_HANDLE) return;
    uint8_t p[3];
    put16(p, link->conn);
    p[2] = 0x13; // remote user terminated
    command(OP_DISCONNECT, p, 3); // the disconnection event resets the state
}
