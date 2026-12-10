// milestone 1: radar. scan for phones advertising the bitchat service uuid and list them.
#include <furi.h>
#include <gui/gui.h>
#include <input/input.h>
#include <furi_hal_bt.h>
#include <furi_ble/event_dispatcher.h>
#include <string.h>

#include "adv.h"

#define TAG "bitchat"

#define HCI_EVT_LE_META       0x3E
#define HCI_SUBEVT_ADV_REPORT 0x02
#define REPORT_FIXED_LEN      10 // event_type, addr_type, addr[6], data_len, rssi
// 60ms interval, 30ms window, same duty as ble_scanner
#define SCAN_INTERVAL 96
#define SCAN_WINDOW   48
#define MAX_PEERS     6
#define PEER_TTL_MS   10000

typedef struct {
    uint8_t addr[6];
    int8_t rssi;
    bool testnet;
    uint32_t last_seen;
} Peer;

typedef struct {
    FuriMutex* mutex;
    Peer peers[MAX_PEERS];
    size_t count;
    uint32_t reports;
} Radar;

static void radar_on_report(Radar* radar, const uint8_t* r) {
    uint8_t data_len = r[8];
    int net = bitchat_net(&r[9], data_len);
    if(!net) return;
    int8_t rssi = (int8_t)r[9 + data_len];

    Peer* peer = NULL;
    for(size_t i = 0; i < radar->count; i++) {
        if(memcmp(radar->peers[i].addr, &r[2], 6) == 0) peer = &radar->peers[i];
    }
    if(!peer) {
        // ponytail: drop new peers when full, the screen only fits a handful anyway
        if(radar->count == MAX_PEERS) return;
        peer = &radar->peers[radar->count++];
        memcpy(peer->addr, &r[2], 6);
        FURI_LOG_I(
            TAG,
            "peer %02X:%02X:%02X:%02X:%02X:%02X rssi %d %s",
            r[7], r[6], r[5], r[4], r[3], r[2],
            rssi,
            net == 2 ? "testnet" : "mainnet");
    }
    peer->rssi = rssi;
    peer->testnet = net == 2;
    peer->last_seen = furi_get_tick();
}

// ble event thread: keep it short
static BleEventAckStatus radar_event(void* event, void* context) {
    Radar* radar = context;
    const uint8_t* p = event; // hci_uart_pckt: type, evt, plen, params
    if(p[1] != HCI_EVT_LE_META || p[3] != HCI_SUBEVT_ADV_REPORT) return BleEventNotAck;
    const uint8_t* end = &p[3] + p[2];
    uint8_t n = p[4];
    const uint8_t* r = &p[5];
    if(furi_mutex_acquire(radar->mutex, 5) != FuriStatusOk) return BleEventAckFlowEnable;
    for(uint8_t i = 0; i < n && r + REPORT_FIXED_LEN <= end; i++) {
        size_t rlen = REPORT_FIXED_LEN + r[8];
        if(r + rlen > end) break;
        radar_on_report(radar, r);
        r += rlen;
    }
    radar->reports++;
    furi_mutex_release(radar->mutex);
    return BleEventAckFlowEnable;
}

static void draw(Canvas* canvas, void* context) {
    Radar* radar = context;
    canvas_clear(canvas);
    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str(canvas, 0, 10, "bitchat radar");
    canvas_set_font(canvas, FontSecondary);

    if(furi_hal_bt_get_radio_stack() != FuriHalBtStackFull) {
        canvas_draw_str(canvas, 0, 26, "Needs full BLE stack");
        canvas_draw_str(canvas, 0, 38, "(patched Momentum)");
        return;
    }

    char line[40];
    furi_mutex_acquire(radar->mutex, FuriWaitForever);
    uint32_t now = furi_get_tick();
    uint8_t y = 22;
    size_t shown = 0;
    for(size_t i = 0; i < radar->count; i++) {
        const Peer* p = &radar->peers[i];
        if(now - p->last_seen > furi_ms_to_ticks(PEER_TTL_MS)) continue;
        snprintf(
            line, sizeof(line), "%02X:%02X:%02X  %ddBm%s",
            p->addr[2], p->addr[1], p->addr[0], p->rssi, p->testnet ? " test" : "");
        canvas_draw_str(canvas, 0, y, line);
        y += 10;
        shown++;
    }
    snprintf(line, sizeof(line), "peers %u  reports %lu", (unsigned)shown, radar->reports);
    furi_mutex_release(radar->mutex);
    if(!shown) canvas_draw_str(canvas, 0, 30, "open bitchat on the phone");
    canvas_draw_str(canvas, 0, 63, line);
}

static void input(InputEvent* event, void* context) {
    furi_message_queue_put(context, event, FuriWaitForever);
}

int32_t bitchat_main(void* p) {
    UNUSED(p);
    Radar* radar = malloc(sizeof(Radar)); // zeroed by furi malloc
    radar->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    FuriMessageQueue* queue = furi_message_queue_alloc(8, sizeof(InputEvent));

    ViewPort* vp = view_port_alloc();
    view_port_draw_callback_set(vp, draw, radar);
    view_port_input_callback_set(vp, input, queue);
    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, vp, GuiLayerFullscreen);

    GapSvcEventHandler* handler = NULL;
    bool scanning = false;
    if(furi_hal_bt_get_radio_stack() == FuriHalBtStackFull) {
        handler = ble_event_dispatcher_register_svc_handler(radar_event, radar);
        uint8_t status = furi_hal_bt_start_scan(SCAN_INTERVAL, SCAN_WINDOW, true);
        scanning = status == 0;
        FURI_LOG_I(TAG, "scan start status 0x%02X", status);
    }

    InputEvent ev;
    for(bool run = true; run;) {
        if(furi_message_queue_get(queue, &ev, 500) == FuriStatusOk) {
            if(ev.type == InputTypeShort && ev.key == InputKeyBack) run = false;
        }
        view_port_update(vp); // redraw twice a second to age out peers
    }

    if(scanning) furi_hal_bt_stop_scan();
    if(handler) {
        furi_delay_ms(100); // let queued reports drain, dispatcher list is not locked
        ble_event_dispatcher_unregister_svc_handler(handler);
    }
    gui_remove_view_port(gui, vp);
    furi_record_close(RECORD_GUI);
    view_port_free(vp);
    furi_message_queue_free(queue);
    furi_mutex_free(radar->mutex);
    free(radar);
    return 0;
}
