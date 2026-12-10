// milestone 2: be a bitchat peripheral, receive the phone's frames, decode and show them.
// every frame is also appended as hex to /ext/apps_data/bitchat/rx.log for debugging over the cli.
#include <furi.h>
#include <gui/gui.h>
#include <input/input.h>
#include <bt/bt_service/bt.h>
#include <furi_hal_bt.h>
#include <furi_hal_rtc.h>
#include <furi_hal_version.h>
#include <storage/storage.h>
#include <string.h>

#include "ident.h"
#include "proto.h"
#include "svc.h"

#define TAG        "bitchat"
#define RX_DEPTH   4
#define LINES      5
#define LINE_LEN   40
#define NICKS      16
#define LOG_PATH   APP_DATA_PATH("rx.log")
#define KEYS_PATH  APP_DATA_PATH(".bt.keys")

typedef struct {
    BcSvcEventType type;
    uint16_t len;
    uint8_t data[BC_RX_MAX];
} RxItem;

typedef struct {
    uint8_t id[BC_ID_LEN];
    uint8_t key[BC_KEY_LEN]; // ed25519, pinned on the first verified announce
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
    Storage* storage;
    BcIdentity ident;
    BcClock clock;
    FuriHalBleProfileBase* profile;
    uint32_t next_announce; // tick
    uint8_t tx[256];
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

static Nick* find_nick(App* app, const uint8_t* id) {
    for(size_t i = 0; i < NICKS; i++) {
        if(app->nicks[i].nick[0] && memcmp(app->nicks[i].id, id, BC_ID_LEN) == 0) {
            return &app->nicks[i];
        }
    }
    return NULL;
}

// "~" + short id: a sender we have no verified announce for
static const char* nick_of(App* app, const uint8_t* id) {
    Nick* n = find_nick(app, id);
    if(n) return n->nick;
    static char hex[10]; // main thread only
    snprintf(hex, sizeof(hex), "~%02x%02x%02x%02x", id[0], id[1], id[2], id[3]);
    return hex;
}

// PROTOCOL.md 2, 3: peer id must match the noise key, the announce must verify against its own
// signing key, and that key stays pinned to the peer id, as iOS does
static const char* check_announce(App* app, const uint8_t* raw, const BcFrame* f, const BcAnnounce* a) {
    uint8_t id[BC_ID_LEN];
    bc_peer_id(a->noise_key, id);
    if(memcmp(id, f->sender, BC_ID_LEN) != 0) return "peer id mismatch";
    if(!bc_frame_verify(raw, f, a->signing_key)) return "bad signature";
    Nick* known = find_nick(app, f->sender);
    if(known && memcmp(known->key, a->signing_key, BC_KEY_LEN) != 0) return "signing key changed";
    return NULL;
}

// pins are never evicted during a run: a new peer could otherwise push one out and re-pin its id
// with another key. a full table refuses new peers instead (fails closed).
// ponytail: someone in range with 16 fresh key pairs can fill it until the app restarts. any
// bounded pin table trades this against re-pinning; persist pins with lru display slots if it bites
static bool remember_nick(App* app, const uint8_t* id, const BcAnnounce* a) {
    Nick* slot = find_nick(app, id);
    for(size_t i = 0; i < NICKS && !slot; i++) {
        if(!app->nicks[i].nick[0]) slot = &app->nicks[i];
    }
    if(!slot) return false;
    if(!slot->nick[0]) {
        // ponytail: pins live in ram, a restart pins each peer again on its next announce.
        // persist them if spoofing across restarts ever matters
        memcpy(slot->key, a->signing_key, BC_KEY_LEN);
    }
    memcpy(slot->id, id, BC_ID_LEN);
    size_t n = MIN(a->nick_len, sizeof(slot->nick) - 1);
    memcpy(slot->nick, a->nick, n);
    slot->nick[n] = 0;
    if(!slot->nick[0]) slot->nick[0] = '?'; // an empty nick would read as a free slot
    return true;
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

// PROTOCOL.md 1: v1, ttl 7 (a direct announce for iOS), signed, TLVs 1-3 only
static void send_announce(App* app) {
    const char* nick = furi_hal_version_get_name_ptr();
    if(!nick) nick = "flipper";
    uint8_t payload[2 + 16 + 2 * (2 + BC_KEY_LEN)];
    size_t plen = bc_announce_build(
        nick, MIN(strlen(nick), 16u), app->ident.noise_pk, app->ident.sign_pk, payload);
    size_t len = bc_frame_build(
        BC_TYPE_ANNOUNCE, bc_clock_now_ms(&app->clock), app->ident.peer_id, payload, plen,
        app->ident.sign_sk, app->tx, sizeof(app->tx));
    if(!len || !bc_profile_send(app->profile, app->tx, len)) {
        add_line(app, "announce send failed");
        return;
    }
    FURI_LOG_I(TAG, "announced as %s (%u B, mtu %u)", nick, (unsigned)len, app->mtu);
}

static void handle_frame(App* app, const uint8_t* data, size_t len) {
    log_frame(app, data, len);
    BcFrame f;
    if(!bc_frame_decode(data, len, &f)) {
        add_line(app, "?? undecodable %u B", (unsigned)len);
        return;
    }
    if(memcmp(f.sender, app->ident.peer_id, BC_ID_LEN) == 0) return; // our own, relayed back
    switch(f.type) {
    case BC_TYPE_ANNOUNCE: {
        BcAnnounce a;
        if(f.flags & BC_FLAG_COMPRESSED) {
            add_line(app, "ANN compressed (todo)");
        } else if(bc_announce_parse(f.payload, f.payload_len, &a)) {
            const char* err = check_announce(app, data, &f, &a);
            if(err) {
                add_line(app, "ANN rejected: %s", err);
            } else if(!remember_nick(app, f.sender, &a)) {
                add_line(app, "ANN ignored: peer table full");
            } else {
                // the clock is learnt only from verified frames
                bc_clock_learn(app->storage, &app->clock, f.timestamp);
                add_line(app, "ANN %s ttl%u", nick_of(app, f.sender), f.ttl);
            }
        } else {
            add_line(app, "ANN bad tlv");
        }
        break;
    }
    case BC_TYPE_MESSAGE: {
        Nick* from = find_nick(app, f.sender);
        if(!from || !bc_frame_verify(data, &f, from->key)) {
            // iOS drops these; show them marked so spoofing stays visible while debugging
            add_line(app, "%s (unverified)", nick_of(app, f.sender));
            break;
        }
        bc_clock_learn(app->storage, &app->clock, f.timestamp);
        if(f.flags & BC_FLAG_COMPRESSED) {
            add_line(app, "%s: (deflate %luB)", nick_of(app, f.sender), f.original_size);
        } else {
            add_line(
                app, "%s: %.*s", nick_of(app, f.sender), (int)MIN(f.payload_len, 30u), f.payload);
        }
        break;
    }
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
    // own short id, and whether the utc offset is known yet (needed before sending anything)
    snprintf(
        head, sizeof(head), "%02x%02x %s", app->ident.peer_id[0], app->ident.peer_id[1],
        app->clock.known ? "clk" : "clk?");
    canvas_draw_str_aligned(canvas, 128, 0, AlignRight, AlignTop, head);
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
    furi_check(bc_identity_load(app->storage, &app->ident));
    bc_clock_load(app->storage, &app->clock);
    FURI_LOG_I(
        TAG, "identity %02x%02x%02x%02x%02x%02x%02x%02x%s", app->ident.peer_id[0],
        app->ident.peer_id[1], app->ident.peer_id[2], app->ident.peer_id[3], app->ident.peer_id[4],
        app->ident.peer_id[5], app->ident.peer_id[6], app->ident.peer_id[7],
        app->ident.created ? " (new)" : "");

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
    app->profile = profile;
    for(bool run = true; run;) {
        // after the phone's own (verified) announce taught us the clock, or right away if it is
        // known from an earlier run; every 10 s after that, iOS forgets a peer 60 s after lastSeen
        if(app->subscribed && app->clock.known &&
           (int32_t)(furi_get_tick() - app->next_announce) >= 0) {
            send_announce(app);
            app->next_announce = furi_get_tick() + furi_ms_to_ticks(10000);
        }
        if(furi_message_queue_get(app->rx, item, 100) == FuriStatusOk) {
            if(item->type == BcSvcEventFrame) {
                handle_frame(app, item->data, item->len);
            } else if(item->type == BcSvcEventSubscribed) {
                app->subscribed = item->len;
                app->next_announce = furi_get_tick(); // announce as soon as the clock allows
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
    memset(&app->ident, 0, sizeof(app->ident)); // secret keys
    furi_message_queue_free(input);
    furi_message_queue_free(app->rx);
    furi_mutex_free(app->mutex);
    free(app);
    return 0;
}
