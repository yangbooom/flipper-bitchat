#include "svc.h"
#include "adv.h"

#include <ble/ble.h>
#include <furi_ble/event_dispatcher.h>
#include <furi_ble/gatt.h>
#include <furi_hal_version.h>
#include <string.h>

#define TAG "bitchat"

// A1B2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C5D, little-endian
#define BC_CHAR_UUID \
    {0x5D, 0x4C, 0x3B, 0x2A, 0x1F, 0x0E, 0x9D, 0x8C, 0x5B, 0x4A, 0xF6, 0xE5, 0xD4, 0xC3, 0xB2, 0xA1}
// ATTR_MODIFIED offset: bit 15 set while more chunks of the same write follow
#define OFFSET_MORE 0x8000

// a notify update is one aci_gatt_update_char_value: at most 249 bytes (ble_gatt_aci.h)
#define TX_CHUNK_MAX 240

typedef struct {
    const uint8_t* data;
    uint16_t len;
} Chunk;

// no context: the value's max length when the characteristic is added. a Chunk: the bytes to notify
static bool bc_char_data(const void* context, const uint8_t** data, uint16_t* len) {
    const Chunk* c = context;
    if(data) *data = c ? c->data : NULL;
    *len = c ? c->len : BC_RX_MAX;
    return false; // nothing to free
}

static const BleGattCharacteristicParams bc_char = {
    .name = "bitchat",
    .data_prop_type = FlipperGattCharacteristicDataCallback,
    .data.callback.fn = bc_char_data,
    .uuid.Char_UUID_128 = BC_CHAR_UUID,
    .uuid_type = UUID_TYPE_128,
    // iOS writes without response, checks for write, subscribes to notify (PROTOCOL.md 8)
    .char_properties = CHAR_PROP_READ | CHAR_PROP_WRITE | CHAR_PROP_WRITE_WITHOUT_RESP |
                       CHAR_PROP_NOTIFY,
    .security_permissions = ATTR_PERMISSION_NONE, // bitchat links are unencrypted
    .gatt_evt_mask = GATT_NOTIFY_ATTRIBUTE_WRITE,
    .is_variable = CHAR_VALUE_LEN_VARIABLE,
};

typedef struct {
    FuriHalBleProfileBase base;
    BcProfileParams params;
    GapSvcEventHandler* handler;
    uint16_t svc_handle;
    BleGattCharacteristicInstance chr;
    uint8_t rx[BC_RX_MAX];
    size_t rx_len;
    volatile uint16_t mtu;
} BcProfile;

static void emit(BcProfile* p, BcSvcEventType type, uint16_t conn, const uint8_t* data, size_t len) {
    if(p->params.callback) p->params.callback(type, conn, data, len, p->params.context);
}

static BleEventAckStatus bc_svc_event(void* event, void* context) {
    BcProfile* p = context;
    // hci_uart_pckt: type, evt code, param len, then vendor ecode (le16) and its data
    const uint8_t* pckt = event;
    if(pckt[1] != HCI_VENDOR_SPECIFIC_DEBUG_EVT_CODE) return BleEventNotAck;
    uint16_t ecode = pckt[3] | (pckt[4] << 8);
    const uint8_t* evt = &pckt[5];

    if(ecode == ACI_ATT_EXCHANGE_MTU_RESP_VSEVT_CODE) {
        const aci_att_exchange_mtu_resp_event_rp0* mtu = (const void*)evt;
        p->mtu = mtu->Server_RX_MTU;
        emit(p, BcSvcEventMtu, mtu->Connection_Handle, NULL, mtu->Server_RX_MTU);
        return BleEventNotAck; // observe only, gap may want it too
    }
    if(ecode != ACI_GATT_ATTRIBUTE_MODIFIED_VSEVT_CODE) return BleEventNotAck;

    const aci_gatt_attribute_modified_event_rp0* mod = (const void*)evt;
    if(mod->Attr_Handle == p->chr.handle + 2) { // cccd
        emit(p, BcSvcEventSubscribed, mod->Connection_Handle, NULL, mod->Attr_Data[0] & 0x01);
        return BleEventAckFlowEnable;
    }
    if(mod->Attr_Handle != p->chr.handle + 1) return BleEventNotAck;

    // long writes arrive in chunks: offset 0 starts a frame, bit 15 says more follow
    uint16_t offset = mod->Offset & ~OFFSET_MORE;
    if(offset == 0) p->rx_len = 0;
    if(offset != p->rx_len || p->rx_len + mod->Attr_Data_Length > BC_RX_MAX) {
        FURI_LOG_W(TAG, "rx chunk dropped: off %u have %u len %u", offset, p->rx_len, mod->Attr_Data_Length);
        p->rx_len = 0;
        return BleEventAckFlowEnable;
    }
    memcpy(&p->rx[p->rx_len], mod->Attr_Data, mod->Attr_Data_Length);
    p->rx_len += mod->Attr_Data_Length;
    if(!(mod->Offset & OFFSET_MORE)) {
        emit(p, BcSvcEventFrame, mod->Connection_Handle, p->rx, p->rx_len);
        p->rx_len = 0;
    }
    return BleEventAckFlowEnable;
}

bool bc_profile_send(FuriHalBleProfileBase* profile, const uint8_t* frame, size_t len) {
    furi_check(profile && profile->config == bc_profile);
    BcProfile* p = (BcProfile*)profile;
    uint16_t mtu = MAX(p->mtu, 23); // the att minimum: a bogus smaller value must not stall the loop
    size_t step = MIN((size_t)mtu - 3, (size_t)TX_CHUNK_MAX);
    for(size_t off = 0; off < len; off += step) {
        Chunk c = {.data = &frame[off], .len = MIN(step, len - off)};
        // returns true on failure; it already retries while the stack is out of buffers
        if(ble_gatt_characteristic_update(p->svc_handle, &p->chr, &c)) return false;
    }
    return true;
}

static FuriHalBleProfileBase* bc_profile_start(FuriHalBleProfileParams params) {
    BcProfile* p = malloc(sizeof(BcProfile));
    p->base.config = bc_profile;
    p->params = *(BcProfileParams*)params;
    p->mtu = 23; // until the phone exchanges a bigger one
    p->handler = ble_event_dispatcher_register_svc_handler(bc_svc_event, p);

    Service_UUID_t uuid;
    memcpy(uuid.Service_UUID_128, bitchat_uuid_le, sizeof(bitchat_uuid_le));
    // service decl + char decl + value + cccd
    furi_check(ble_gatt_service_add(UUID_TYPE_128, &uuid, PRIMARY_SERVICE, 4, &p->svc_handle));
    ble_gatt_characteristic_init(p->svc_handle, &bc_char, &p->chr);
    return &p->base;
}

static void bc_profile_stop(FuriHalBleProfileBase* base) {
    furi_check(base && base->config == bc_profile);
    BcProfile* p = (BcProfile*)base;
    ble_event_dispatcher_unregister_svc_handler(p->handler);
    ble_gatt_characteristic_delete(p->svc_handle, &p->chr);
    ble_gatt_service_delete(p->svc_handle);
    free(p);
}

static void bc_profile_gap_config(GapConfig* config, FuriHalBleProfileParams params) {
    UNUSED(params);
    memset(config, 0, sizeof(*config));
    config->adv_service.UUID_Type = UUID_TYPE_128;
    memcpy(config->adv_service.Service_UUID_128, bitchat_uuid_le, sizeof(bitchat_uuid_le));
    config->bonding_mode = false;
    config->pairing_method = GapPairingNone;
    // own mac so iOS does not reuse its cached gatt table of the stock Flipper profile
    memcpy(config->mac_address, furi_hal_version_get_ble_mac(), sizeof(config->mac_address));
    config->mac_address[2] += 2;
    // no name: flags + uuid128 already fill the 31-byte legacy adv, and with "bitchat" added
    // set_discoverable failed with 0x92. iOS does not need one (PROTOCOL.md 8)
    config->conn_param.conn_int_min = 0x06; // 7.5 ms, same as the stock profiles
    config->conn_param.conn_int_max = 0x24; // 45 ms
}

static const FuriHalBleProfileTemplate bc_profile_template = {
    .start = bc_profile_start,
    .stop = bc_profile_stop,
    .get_gap_config = bc_profile_gap_config,
};

const FuriHalBleProfileTemplate* const bc_profile = &bc_profile_template;
