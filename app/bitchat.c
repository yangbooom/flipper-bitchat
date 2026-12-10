// milestone 2: be a bitchat peripheral, receive the phone's frames, decode and show them.
// every frame is also appended as hex to /ext/apps_data/bitchat/rx.log for debugging over the cli.
#include <furi.h>
#include <gui/gui.h>
#include <input/input.h>
#include <bt/bt_service/bt.h>
#include <furi_hal_bt.h>
#include <furi_hal_rtc.h>
#include <storage/storage.h>
#include <string.h>

#include "proto.h"
#include "svc.h"

#define TAG        "bitchat"
#define RX_DEPTH   4
#define LINES      5
#define LINE_LEN   40
#define NICKS      8
#define LOG_PATH   APP_DATA_PATH("rx.log")
#define KEYS_PATH  APP_DATA_PATH(".bt.keys")

typedef struct {
    BcSvcEventType type;
    uint16_t len;
    uint8_t data[BC_RX_MAX];
} RxItem;

typedef struct {
    uint8_t id[BC_ID_LEN];
    char nick[16];
} Nick;

typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* rx;
    uint32_t rx_dropped;
    BtStatus bt_status;
    uint16_t mtu;
    bool subscribed;
    char lines[LINES][LINE_LEN];
    uint8_t line_next;
    Nick nicks[NICKS];
    uint8_t nick_next;
    Storage* storage;
    // filled on the ble event thread (its stack is 1280 B, too small for an RxItem); the queue copies it
    RxItem* ble_item;
} App;

// ble event thread
static void on_svc(BcSvcEventType type, const uint8_t* data, size_t len, void* ctx) {
    App* app = ctx;
    RxItem* item = app->ble_item;
    item->type = type;
    item->len = len;
    if(data) memcpy(item->data, data, MIN(len, sizeof(item->data)));
    if(furi_message_queue_put(app->rx, item, 0) != FuriStatusOk) app->rx_dropped++;
}

static void on_bt_status(BtStatus status, void* ctx) {
    App* app = ctx;
    app->bt_status = status;
}

static void add_line(App* app, const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    vsnprintf(app->lines[app->line_next], LINE_LEN, fmt, args);
    FURI_LOG_I(TAG, "%s", app->lines[app->line_next]);
    app->line_next = (app->line_next + 1) % LINES;
    furi_mutex_release(app->mutex);
    va_end(args);
}

static const char* nick_of(App* app, const uint8_t* id) {
    for(size_t i = 0; i < NICKS; i++) {
        if(app->nicks[i].nick[0] && memcmp(app->nicks[i].id, id, BC_ID_LEN) == 0) {
            return app->nicks[i].nick;
        }
    }
    static char hex[9]; // main thread only
    snprintf(hex, sizeof(hex), "%02x%02x%02x%02x", id[0], id[1], id[2], id[3]);
    return hex;
}

static void remember_nick(App* app, const uint8_t* id, const BcAnnounce* a) {
    Nick* slot = NULL;
    for(size_t i = 0; i < NICKS && !slot; i++) {
        if(memcmp(app->nicks[i].id, id, BC_ID_LEN) == 0) slot = &app->nicks[i];
    }
    if(!slot) { // ponytail: round robin, 8 peers is plenty for one phone and its relays
        slot = &app->nicks[app->nick_next];
        app->nick_next = (app->nick_next + 1) % NICKS;
    }
    memcpy(slot->id, id, BC_ID_LEN);
    // "~" marks a nick taken from an unverified announce
    slot->nick[0] = '~';
    size_t n = MIN(a->nick_len, sizeof(slot->nick) - 2);
    memcpy(&slot->nick[1], a->nick, n);
    slot->nick[n + 1] = 0;
}

// open, append, close per frame: survives a crash and never holds the file while the cli reads it
static void log_frame(App* app, const uint8_t* data, size_t len) {
    File* log = storage_file_alloc(app->storage);
    if(storage_file_open(log, LOG_PATH, FSAM_WRITE, FSOM_OPEN_APPEND)) {
        char hex[65];
        int n = snprintf(hex, sizeof(hex), "%lu ", furi_hal_rtc_get_timestamp());
        storage_file_write(log, hex, n);
        for(size_t i = 0; i < len; i += 32) {
            size_t chunk = MIN(32u, len - i);
            for(size_t j = 0; j < chunk; j++) snprintf(&hex[j * 2], 3, "%02x", data[i + j]);
            storage_file_write(log, hex, chunk * 2);
        }
        storage_file_write(log, "\n", 1);
    }
    storage_file_close(log);
    storage_file_free(log);
}

static void handle_frame(App* app, const uint8_t* data, size_t len) {
    log_frame(app, data, len);
    BcFrame f;
    if(!bc_frame_decode(data, len, &f)) {
        add_line(app, "?? undecodable %u B", (unsigned)len);
        return;
    }
    switch(f.type) {
    case BC_TYPE_ANNOUNCE: {
        BcAnnounce a;
        if(f.flags & BC_FLAG_COMPRESSED) {
            add_line(app, "ANN compressed (todo)");
        } else if(bc_announce_parse(f.payload, f.payload_len, &a)) {
            // ponytail: unverified, anyone nearby can claim any nick. milestone 3 adds SHA-256
            // (peerID == sha256(noise key)[0..8]) and Ed25519 verify with first-key pinning, like iOS
            remember_nick(app, f.sender, &a);
            add_line(app, "ANN %s ttl%u", nick_of(app, f.sender), f.ttl);
        } else {
            add_line(app, "ANN bad tlv");
        }
        break;
    }
    case BC_TYPE_MESSAGE:
        if(f.flags & BC_FLAG_COMPRESSED) {
            add_line(app, "%s: (deflate %luB)", nick_of(app, f.sender), f.original_size);
        } else {
            add_line(
                app, "%s: %.*s", nick_of(app, f.sender), (int)MIN(f.payload_len, 30u), f.payload);
        }
        break;
    case BC_TYPE_FRAGMENT:
        if(f.payload_len >= 13) {
            const uint8_t* p = f.payload;
            add_line(
                app, "FRAG %u/%u of %s", (p[8] << 8 | p[9]) + 1, p[10] << 8 | p[11],
                bc_type_name(p[12]));
        }
        break;
    default:
        add_line(app, "%s from %s", bc_type_name(f.type), nick_of(app, f.sender));
    }
}

static void draw(Canvas* canvas, void* ctx) {
    App* app = ctx;
    canvas_clear(canvas);
    canvas_set_font(canvas, FontPrimary);
    const char* st = app->bt_status == BtStatusConnected   ? (app->subscribed ? "linked" : "conn") :
                     app->bt_status == BtStatusAdvertising ? "adv" :
                                                             "off";
    char head[32];
    snprintf(head, sizeof(head), "bitchat %s", st);
    canvas_draw_str(canvas, 0, 10, head);
    canvas_set_font(canvas, FontSecondary);
    if(app->mtu) {
        snprintf(head, sizeof(head), "mtu %u", app->mtu);
        canvas_draw_str_aligned(canvas, 128, 0, AlignRight, AlignTop, head);
    }
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    for(uint8_t i = 0; i < LINES; i++) {
        canvas_draw_str(canvas, 0, 21 + i * 10, app->lines[(app->line_next + i) % LINES]);
    }
    furi_mutex_release(app->mutex);
}

static void on_input(InputEvent* event, void* ctx) {
    furi_message_queue_put(ctx, event, FuriWaitForever);
}

int32_t bitchat_main(void* p) {
    UNUSED(p);
    App* app = malloc(sizeof(App)); // zeroed by furi malloc
    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->rx = furi_message_queue_alloc(RX_DEPTH, sizeof(RxItem));
    FuriMessageQueue* input = furi_message_queue_alloc(8, sizeof(InputEvent));

    app->ble_item = malloc(sizeof(RxItem));
    app->storage = furi_record_open(RECORD_STORAGE);

    ViewPort* vp = view_port_alloc();
    view_port_draw_callback_set(vp, draw, app);
    view_port_input_callback_set(vp, on_input, input);
    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, vp, GuiLayerFullscreen);

    Bt* bt = furi_record_open(RECORD_BT);
    bt_disconnect(bt);
    furi_delay_ms(200); // let core2 flush its nvm, as the hid app does
    bt_keys_storage_set_storage_path(bt, KEYS_PATH);
    BcProfileParams params = {.callback = on_svc, .context = app};
    FuriHalBleProfileBase* profile = bt_profile_start(bt, bc_profile, &params);
    furi_check(profile);
    furi_hal_bt_start_advertising();
    bt_set_status_changed_callback(bt, on_bt_status, app);
    add_line(app, "waiting for phone");

    RxItem* item = malloc(sizeof(RxItem));
    InputEvent ev;
    for(bool run = true; run;) {
        if(furi_message_queue_get(app->rx, item, 100) == FuriStatusOk) {
            if(item->type == BcSvcEventFrame) {
                handle_frame(app, item->data, item->len);
            } else if(item->type == BcSvcEventSubscribed) {
                app->subscribed = item->len;
                add_line(app, item->len ? "phone subscribed" : "phone unsubscribed");
            } else if(item->type == BcSvcEventMtu) {
                app->mtu = item->len;
            }
        }
        while(furi_message_queue_get(input, &ev, 0) == FuriStatusOk) {
            if(ev.type == InputTypeShort && ev.key == InputKeyBack) run = false;
        }
        view_port_update(vp);
    }

    bt_set_status_changed_callback(bt, NULL, NULL);
    bt_disconnect(bt);
    furi_delay_ms(200);
    bt_keys_storage_set_default_path(bt);
    furi_check(bt_profile_restore_default(bt));
    furi_record_close(RECORD_BT);

    gui_remove_view_port(gui, vp);
    furi_record_close(RECORD_GUI);
    view_port_free(vp);
    furi_record_close(RECORD_STORAGE);
    if(app->rx_dropped) FURI_LOG_W(TAG, "dropped %lu rx events", app->rx_dropped);
    free(item);
    free(app->ble_item);
    furi_message_queue_free(input);
    furi_message_queue_free(app->rx);
    furi_mutex_free(app->mutex);
    free(app);
    return 0;
}
