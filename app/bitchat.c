// bitchat peripheral: the phone connects, both sides announce, public messages go both ways.
// every received frame is also appended as hex to /ext/apps_data/bitchat/rx.log for debugging.
// one chat on screen at a time: #mesh (public) or @nick (private). keys: up/down scroll,
// left/right pick a preset, ok opens the keyboard with it for the chat on screen (send as is or
// type over it), long ok picks the chat, back quits
#include <furi.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/modules/submenu.h>
#include <gui/modules/text_input.h>
#include <input/input.h>
#include <bt/bt_service/bt.h>
#include <furi_hal_bt.h>
#include <furi_hal_random.h>
#include <furi_hal_rtc.h>
#include <furi_hal_version.h>
#include <storage/storage.h>
#include <string.h>

#include "dm.h"
#include "ident.h"
#include "link.h"
#include "proto.h"
#include "svc.h"

#define TAG        "bitchat"
#define RX_DEPTH   4
#define ROWS       80 // history: a 560-char message takes 27 rows
#define ROW_LEN    22 // ponytail: fixed wrap at 21 chars of the secondary font, measure if it clips
#define VISIBLE    4
#define SEEN       32
#define DRAFT_LEN  128
#define SENT_KEEP  4
// iOS hides public messages over its spam limits (SpamFilterConfig.swift, TransportConfig.swift):
// a burst of 5-6 per sender then one per 10 s, and a text of 10+ chars only twice per 10 minutes
#define BURST      5
#define REFILL_MS  10000
#define REPEAT_MS  (10 * 60 * 1000)
enum { ViewChat, ViewKeyboard, ViewPeers };
// chats: CHAT_MESH, or 1 + an index into nicks (that peer's private chat)
#define CHAT_MESH 0
#define CHAT_ALL  0xFF // status lines, shown in every chat
#define DM_SLOTS   4
#define DM_WAIT_MS 10000 // iOS gives an initiator 10 s too
#define NICKS      16
#define LOG_PATH   APP_DATA_PATH("rx.log")
#define KEYS_PATH  APP_DATA_PATH(".bt.keys")

#define RX_LINK_DOWN 0x80 // RxItem type beside the BcSvcEventType values
#define RELAYED      64

typedef struct {
    uint8_t type;
    uint8_t link; // 0: the phone on our gatt server, 1: the device we connected to
    uint16_t len;
    uint8_t data[BC_RX_MAX];
} RxItem;

typedef struct {
    uint8_t id[BC_ID_LEN];
    uint8_t key[BC_KEY_LEN]; // ed25519, pinned on the first verified announce
    char nick[16];
} Nick;

typedef struct {
    uint8_t sender[BC_ID_LEN];
    uint64_t timestamp;
    uint8_t type;
} Seen;

typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* rx;
    uint32_t rx_dropped;
    uint16_t mtu;
    bool subscribed;
    BcLink* link;
    BcLinkState link_state;
    uint8_t direct[2][BC_ID_LEN]; // the device at the other end of each link, by its ttl 7 announce
    uint32_t relayed[RELAYED]; // frames forwarded, without their ttl
    uint8_t relayed_next;
    uint32_t relay_count;
    uint64_t shown; // what the last redraw showed, see on_tick
    struct {
        uint32_t id; // hash of the message id
        uint8_t row; // the first row of its "me." line
        uint8_t chat; // the recipient's chat, 0 once marked
    } sent_dm[8];
    uint8_t sent_dm_next;
    uint8_t marks; // counts delivered marks, so the tick redraws
    uint8_t relay_buf[BC_RX_MAX];
    char rows[ROWS][ROW_LEN];
    uint8_t row_chat[ROWS];
    uint8_t room; // the chat on screen
    uint32_t unread; // bit c: chat c got a line while another was on screen
    uint8_t row_next, row_count, scroll;
    uint8_t preset;
    uint64_t last_tx_ts;
    Seen seen[SEEN]; // verified messages, iOS relays copies (PROTOCOL.md 9)
    uint8_t seen_next;
    BcAssembly assembly;
    ViewDispatcher* vd;
    View* chat;
    TextInput* keyboard;
    char draft[DRAFT_LEN];
    bool draft_dm;
    uint8_t draft_peer[BC_ID_LEN]; // the recipient is fixed when the keyboard opens
    char dm_header[40];
    Submenu* peers;
    BcDm dm[DM_SLOTS];
    struct {
        bool active;
        uint8_t peer[BC_ID_LEN];
        uint32_t tick;
        char text[DRAFT_LEN];
    } dm_pending; // typed before the session existed, sent once our handshake completes
    uint32_t dm_seen[8]; // message ids, iOS resends until it gets our delivered ack
    uint8_t dm_seen_next;
    uint8_t dm_buf[BC_ASM_MAX];
    RxItem* item;
    uint32_t tokens_ms; // send budget, in ms of refill: BURST * REFILL_MS when full
    uint32_t tokens_at; // tick of the last refill
    struct {
        uint32_t hash, tick;
    } sent[SENT_KEEP];
    uint8_t sent_next;
    uint8_t plain[BC_ASM_MAX]; // inflated payload
    Nick nicks[NICKS];
    Storage* storage;
    BcIdentity ident;
    BcClock clock;
    FuriHalBleProfileBase* profile;
    uint32_t next_announce; // tick
    uint8_t tx[512];
    // filled on the ble event thread (its stack is 1280 B, too small for an RxItem); the queue copies it
    RxItem* ble_item;
} App;

// ble event thread
static void on_svc(BcSvcEventType type, uint16_t conn, const uint8_t* data, size_t len, void* ctx) {
    App* app = ctx;
    // the device we connected to may use our gatt server too: that is still the relay link.
    // ponytail: its subscription is then taken as the phone's; harmless, it dedups our copies
    bool via_link = app->link && conn == bc_link_conn(app->link);
    if(via_link && type != BcSvcEventFrame) return;
    RxItem* item = app->ble_item;
    item->type = type;
    item->link = via_link;
    item->len = len;
    if(data) memcpy(item->data, data, MIN(len, sizeof(item->data)));
    if(furi_message_queue_put(app->rx, item, 0) != FuriStatusOk) app->rx_dropped++;
}

// ble event thread too, same as on_svc
static void on_link(const uint8_t* frame, size_t len, void* ctx) {
    App* app = ctx;
    RxItem* item = app->ble_item;
    item->type = len ? BcSvcEventFrame : RX_LINK_DOWN;
    item->link = 1;
    item->len = MIN(len, sizeof(item->data));
    if(len) memcpy(item->data, frame, item->len);
    if(furi_message_queue_put(app->rx, item, 0) != FuriStatusOk) app->rx_dropped++;
}

// own frames go out on every link
static bool send_all(App* app, const uint8_t* frame, size_t len) {
    bool ok = false;
    if(app->subscribed) ok |= bc_profile_send(app->profile, frame, len);
    if(bc_link_state(app->link) == BcLinkUp) ok |= bc_link_send(app->link, frame, len);
    return ok;
}

static bool connected(App* app) {
    return app->subscribed || bc_link_state(app->link) == BcLinkUp;
}

static const char* const presets[] = {
    "hi from flipper", "ok", "yes", "no", "on my way", "lol", "brb", "testing 1 2 3",
};
#define PRESETS (sizeof(presets) / sizeof(presets[0]))

// the flipper fonts have no hangul or emoji: each non-ascii character shows as one '?'
static bool row_shown(App* app, uint8_t chat) {
    return chat == CHAT_ALL || chat == app->room;
}

// rows of the chat on screen, the most scroll can go back
static uint8_t shown_rows(App* app) {
    uint8_t n = 0;
    for(uint8_t back = 1; back <= app->row_count; back++) {
        n += row_shown(app, app->row_chat[(app->row_next + ROWS - back) % ROWS]);
    }
    return n;
}

#define add_line(app, ...) add_chat_line(app, CHAT_ALL, __VA_ARGS__)

static void add_chat_line(App* app, uint8_t chat, const char* fmt, ...) {
    char text[600];
    va_list args;
    va_start(args, fmt);
    vsnprintf(text, sizeof(text), fmt, args);
    va_end(args);
    FURI_LOG_I(TAG, "%s", text);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    char* row = NULL;
    size_t col = ROW_LEN - 1; // full: the first character opens a new row
    for(const uint8_t* c = (const uint8_t*)text; *c; c++) {
        if((*c & 0xC0) == 0x80) continue; // utf-8 continuation byte
        if(col == ROW_LEN - 1) {
            row = app->rows[app->row_next];
            app->row_chat[app->row_next] = chat;
            app->row_next = (app->row_next + 1) % ROWS;
            if(app->row_count < ROWS) app->row_count++;
            if(row_shown(app, chat) && app->scroll && app->scroll + VISIBLE < shown_rows(app))
                app->scroll++; // stay put
            col = 0;
            memset(row, 0, ROW_LEN);
        }
        row[col++] = *c >= 0x80 ? '?' : *c < 0x20 ? ' ' : (char)*c;
    }
    if(!row_shown(app, chat)) app->unread |= 1u << chat;
    furi_mutex_release(app->mutex);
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
// the private chat with id, CHAT_ALL for a peer that never announced
static uint8_t chat_of(App* app, const uint8_t* id) {
    Nick* n = find_nick(app, id);
    return n ? 1 + (n - app->nicks) : CHAT_ALL;
}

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
    if(!len || !send_all(app, app->tx, len)) {
        add_line(app, "announce send failed");
        return;
    }
    FURI_LOG_I(TAG, "announced as %s (%u B, mtu %u)", nick, (unsigned)len, app->mtu);
}

// exact match on sender, timestamp and type, like iOS minus its payload hash
static bool seen_before(App* app, const BcFrame* f) {
    for(size_t i = 0; i < SEEN; i++) {
        const Seen* e = &app->seen[i];
        if(e->type == f->type && e->timestamp == f->timestamp &&
           memcmp(e->sender, f->sender, BC_ID_LEN) == 0)
            return true;
    }
    return false;
}

static void dispatch(App* app, const uint8_t* raw, size_t raw_len, const BcFrame* f, int from);

// PROTOCOL.md 6: the slices of one original frame, in order, then decoded as a normal frame
static void handle_fragment(App* app, const BcFrame* f) {
    size_t len = bc_fragment_add(&app->assembly, f);
    if(!len) return;
    BcFrame inner;
    if(!bc_frame_decode(app->assembly.buf, len, &inner) || inner.type != app->assembly.type ||
       memcmp(inner.sender, app->assembly.sender, BC_ID_LEN) != 0) {
        add_line(app, "?? bad reassembled frame");
        return;
    }
    // never recurses again: inner is no fragment. not relayed: its fragments were
    dispatch(app, app->assembly.buf, len, &inner, -1);
}

static uint32_t id_hash(const uint8_t* id, size_t len) {
    uint32_t h = 2166136261u;
    for(size_t i = 0; i < len; i++) h = (h ^ id[i]) * 16777619u;
    return h;
}

static bool send_directed(App* app, uint8_t type, const uint8_t* to, const uint8_t* p, size_t n) {
    size_t fl = bc_frame_build_directed(
        type, bc_clock_now_ms(&app->clock), app->ident.peer_id, to, p, n, app->tx, sizeof(app->tx));
    return fl && send_all(app, app->tx, fl);
}

// sealed into a 0x11 frame to the slot's peer
static bool dm_send(App* app, BcDm* dm, const uint8_t* pt, size_t len) {
    size_t n = bc_dm_seal(dm, pt, len, app->dm_buf, 300);
    return n && send_directed(app, BC_NOISE_ENCRYPTED, dm->peer, app->dm_buf, n);
}

// PROTOCOL.md 12.5: a fresh uuid string as the message id, text <= 255 bytes
static void send_dm_now(App* app, BcDm* dm, const char* text) {
    uint8_t r[16];
    furi_hal_random_fill_buf(r, sizeof(r));
    r[6] = (r[6] & 0x0F) | 0x40; // uuid v4
    r[8] = (r[8] & 0x3F) | 0x80;
    char id[37];
    snprintf(
        id, sizeof(id), "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X", r[0],
        r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11], r[12], r[13], r[14],
        r[15]);
    uint8_t pt[1 + 2 + 36 + 2 + DRAFT_LEN];
    size_t n = bc_dm_message(id, text, pt, sizeof(pt));
    if(!n || !dm_send(app, dm, pt, n)) {
        add_chat_line(app, chat_of(app, dm->peer), "send failed");
        return;
    }
    // "me." until the other side acknowledges it, then "me:"
    uint8_t row = app->row_next;
    add_chat_line(app, chat_of(app, dm->peer), "me. %s", text);
    app->sent_dm[app->sent_dm_next].id = id_hash((const uint8_t*)id, strlen(id));
    app->sent_dm[app->sent_dm_next].row = row;
    app->sent_dm[app->sent_dm_next].chat = chat_of(app, dm->peer);
    app->sent_dm_next = (app->sent_dm_next + 1) % COUNT_OF(app->sent_dm);
}

// only the recipient's ack marks a message, once. the row may have been reused by newer lines
// since: it must still be a "me." line of the same chat
static void mark_delivered(App* app, const uint8_t* from, const uint8_t* id, size_t len) {
    uint32_t h = id_hash(id, len);
    uint8_t chat = chat_of(app, from);
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    for(size_t i = 0; i < COUNT_OF(app->sent_dm); i++) {
        if(app->sent_dm[i].id != h || app->sent_dm[i].chat != chat || chat == CHAT_ALL) continue;
        app->sent_dm[i].chat = 0;
        uint8_t r = app->sent_dm[i].row;
        if(app->row_chat[r] != chat || strncmp(app->rows[r], "me. ", 4) != 0) continue;
        app->rows[r][2] = ':';
        app->marks++;
    }
    furi_mutex_release(app->mutex);
}

// PROTOCOL.md 12: XX either way round; a slot per peer, a working one is never taken over
static void handle_handshake(App* app, const BcFrame* f) {
    if(!find_nick(app, f->sender)) { // iOS announces before it handshakes; strangers get no slot
        FURI_LOG_D(TAG, "handshake from an unannounced peer");
        return;
    }
    BcDm* dm = bc_dm_slot(app->dm, DM_SLOTS, f->sender, f->payload_len == 32);
    if(!dm) {
        add_line(app, "DM from %s refused: busy", nick_of(app, f->sender));
        return;
    }
    uint8_t e_sk[32], reply[96];
    uint32_t gen = dm->gen;
    furi_hal_random_fill_buf(e_sk, sizeof(e_sk));
    int n = bc_dm_handshake(
        dm, app->ident.peer_id, app->ident.noise_sk, e_sk, f->sender, f->payload, f->payload_len,
        reply, sizeof(reply));
    memset(e_sk, 0, sizeof(e_sk)); // copied into the handshake state
    if(n < 0) {
        add_chat_line(app, chat_of(app, f->sender), "handshake failed");
        return;
    }
    if(n > 0 && !send_directed(app, BC_NOISE_HANDSHAKE, f->sender, reply, n)) {
        add_chat_line(app, chat_of(app, f->sender), "send failed");
        return;
    }
    if(dm->gen == gen) return; // not complete yet
    FURI_LOG_I(TAG, "private chat open with %s", nick_of(app, f->sender));
    if(app->dm_pending.active && memcmp(app->dm_pending.peer, f->sender, BC_ID_LEN) == 0) {
        app->dm_pending.active = false;
        send_dm_now(app, dm, app->dm_pending.text);
    }
}

static void handle_encrypted(App* app, const BcFrame* f) {
    BcDm* dm = bc_dm_slot(app->dm, DM_SLOTS, f->sender, false);
    if(!dm || !dm->ready) {
        FURI_LOG_D(TAG, "0x11 without a session"); // iOS re-handshakes on its own
        return;
    }
    uint8_t* pt = app->plain;
    int n = bc_dm_open(dm, f->payload, f->payload_len, pt, sizeof(app->plain));
    if(n < 1) {
        FURI_LOG_W(TAG, "0x11 does not open");
        return;
    }
    if(pt[0] == BC_DM_PRIVATE) {
        const uint8_t *id, *text;
        size_t id_len, text_len;
        if(!bc_dm_parse(pt + 1, n - 1, &id, &id_len, &text, &text_len)) {
            add_chat_line(app, chat_of(app, f->sender), "?? bad message");
            return;
        }
        uint32_t h = id_hash(id, id_len);
        bool seen = false;
        for(size_t i = 0; i < COUNT_OF(app->dm_seen); i++) seen |= app->dm_seen[i] == h;
        if(!seen) {
            app->dm_seen[app->dm_seen_next] = h;
            app->dm_seen_next = (app->dm_seen_next + 1) % COUNT_OF(app->dm_seen);
            add_chat_line(
                app, chat_of(app, f->sender), "%s: %.*s", nick_of(app, f->sender), (int)text_len,
                text);
        }
        // ack every copy: iOS resends until one arrives
        uint8_t ack[1 + 255];
        ack[0] = BC_DM_DELIVERED;
        memcpy(&ack[1], id, id_len);
        if(!dm_send(app, dm, ack, 1 + id_len)) FURI_LOG_W(TAG, "ack not sent");
    } else if(pt[0] == BC_DM_DELIVERED || pt[0] == BC_DM_READ) {
        mark_delivered(app, f->sender, pt + 1, n - 1);
    } else {
        FURI_LOG_D(TAG, "DM payload type %02x ignored", pt[0]);
    }
}

// PROTOCOL.md 14: what iOS does on a sparse mesh (RelayController.swift, degree <= 2): every
// valid frame not from or for us goes on with ttl - 1, here to the link it did not come from
static void relay(App* app, const uint8_t* raw, size_t len, const BcFrame* f, int from) {
    if(from < 0 || f->ttl <= 1 || len > sizeof(app->relay_buf)) return;
    if(f->recipient && memcmp(f->recipient, app->ident.peer_id, BC_ID_LEN) == 0) return;
    uint32_t h = 2166136261u; // fnv-1a of the frame without its ttl: a copy coming back matches
    for(size_t i = 0; i < len; i++) h = (h ^ (i == 2 ? 0 : raw[i])) * 16777619u;
    for(size_t i = 0; i < RELAYED; i++) {
        if(app->relayed[i] == h) return;
    }
    app->relayed[app->relayed_next] = h;
    app->relayed_next = (app->relayed_next + 1) % RELAYED;
    memcpy(app->relay_buf, raw, len);
    app->relay_buf[2] = MIN(f->ttl, 7) - 1;
    bool ok = from == 0 ? bc_link_state(app->link) == BcLinkUp &&
                              bc_link_send(app->link, app->relay_buf, len) :
                          app->subscribed && bc_profile_send(app->profile, app->relay_buf, len);
    if(!ok) return;
    app->relay_count++;
    FURI_LOG_I(
        TAG, "relay %s %s ttl%u %s", bc_type_name(f->type), nick_of(app, f->sender),
        app->relay_buf[2], from ? "to phone" : "to link");
}

// the link we opened reached the phone that is already connected to us: find another device.
// the ttl is not signed, so a link's device is fixed by its first verified ttl-7 announce and a
// later copy with a forged ttl cannot move it
static void note_direct(App* app, const BcFrame* f, int from) {
    static const uint8_t none[BC_ID_LEN] = {0};
    if(from < 0 || f->ttl != 7) return; // relayed, not the device at the other end
    if(memcmp(app->direct[from], none, BC_ID_LEN) != 0) return;
    memcpy(app->direct[from], f->sender, BC_ID_LEN);
    if(memcmp(app->direct[0], none, BC_ID_LEN) == 0) return;
    if(memcmp(app->direct[0], app->direct[1], BC_ID_LEN) == 0) {
        FURI_LOG_I(TAG, "link: same device as the phone, trying another");
        bc_link_drop(app->link, true);
        memset(app->direct[1], 0, BC_ID_LEN);
    }
}

static void dispatch(App* app, const uint8_t* raw, size_t raw_len, const BcFrame* frame, int from) {
    if(memcmp(frame->sender, app->ident.peer_id, BC_ID_LEN) == 0) return; // our own, relayed back
    BcFrame f = *frame;
    if(f.flags & BC_FLAG_COMPRESSED) {
        // signatures cover the compressed bytes (raw), the handlers below see the plain payload
        if(!bc_inflate(f.payload, f.payload_len, app->plain, f.original_size, sizeof(app->plain))) {
            add_line(app, "?? %s: cannot inflate %luB", bc_type_name(f.type), f.original_size);
            return;
        }
        f.payload = app->plain;
        f.payload_len = f.original_size;
    }
    switch(f.type) {
    case BC_TYPE_ANNOUNCE: {
        BcAnnounce a;
        if(!bc_announce_parse(f.payload, f.payload_len, &a)) {
            add_line(app, "ANN bad tlv");
            break;
        }
        const char* err = check_announce(app, raw, frame, &a);
        if(err) {
            add_line(app, "ANN rejected: %s", err);
        } else if(!remember_nick(app, f.sender, &a)) {
            add_line(app, "ANN ignored: peer table full");
        } else {
            // the clock is learnt only from verified frames
            bc_clock_learn(app->storage, &app->clock, f.timestamp);
            FURI_LOG_I(TAG, "ANN %s ttl%u", nick_of(app, f.sender), f.ttl);
            note_direct(app, &f, from);
            relay(app, raw, raw_len, frame, from);
        }
        break;
    }
    case BC_TYPE_MESSAGE: {
        Nick* author = find_nick(app, f.sender);
        if(!author || !bc_frame_verify(raw, frame, author->key)) {
            // iOS drops these; show them marked so spoofing stays visible while debugging
            add_chat_line(app, CHAT_MESH, "%s (unverified)", nick_of(app, f.sender));
            break;
        }
        relay(app, raw, raw_len, frame, from);
        if(seen_before(app, &f)) break; // remembered only once verified: a forgery cannot mask it
        Seen* e = &app->seen[app->seen_next];
        memcpy(e->sender, f.sender, BC_ID_LEN);
        e->timestamp = f.timestamp;
        e->type = f.type;
        app->seen_next = (app->seen_next + 1) % SEEN;
        bc_clock_learn(app->storage, &app->clock, f.timestamp);
        add_chat_line(
            app, CHAT_MESH, "%s: %.*s", nick_of(app, f.sender), (int)MIN(f.payload_len, 560u),
            f.payload);
        break;
    }
    case BC_TYPE_FRAGMENT:
        relay(app, raw, raw_len, frame, from); // as they come: the next hop reassembles
        handle_fragment(app, &f);
        break;
    case BC_NOISE_HANDSHAKE:
    case BC_NOISE_ENCRYPTED:
        if(!f.recipient) break;
        if(memcmp(f.recipient, app->ident.peer_id, BC_ID_LEN) != 0) {
            relay(app, raw, raw_len, frame, from); // someone else's private chat, sealed
            break;
        }
        if(f.type == BC_NOISE_HANDSHAKE) {
            handle_handshake(app, &f);
        } else {
            handle_encrypted(app, &f);
        }
        break;
    default: // sync requests, prekey bundles, ...: nothing to show
        FURI_LOG_D(TAG, "%s from %s", bc_type_name(f.type), nick_of(app, f.sender));
    }
}

static void handle_frame(App* app, const uint8_t* data, size_t len, int from) {
    log_frame(app, data, len);
    BcFrame f;
    if(!bc_frame_decode(data, len, &f)) {
        add_line(app, "?? undecodable %u B", (unsigned)len);
        return;
    }
    dispatch(app, data, len, &f, from);
}

static uint32_t ticks_ms(uint32_t ticks) {
    return (uint32_t)((uint64_t)ticks * 1000 / furi_kernel_get_tick_frequency());
}

static uint32_t text_hash(const char* t) {
    uint32_t h = 2166136261u;
    while(*t) h = (h ^ (uint8_t)*t++) * 16777619u;
    return h;
}

// why the phone would hide this message now, or NULL. ponytail: exact repeats only, iOS also
// hides near copies (80% similar)
static const char* spam_limit(App* app, const char* text, char* why, size_t len) {
    uint32_t now = furi_get_tick();
    uint32_t full = BURST * REFILL_MS;
    app->tokens_ms = MIN(full, app->tokens_ms + ticks_ms(now - app->tokens_at));
    app->tokens_at = now;
    if(app->tokens_ms < REFILL_MS) {
        snprintf(why, len, "slow down: wait %lus", (REFILL_MS - app->tokens_ms + 999) / 1000);
        return why;
    }
    if(strlen(text) >= 10) {
        uint32_t h = text_hash(text);
        int copies = 0;
        for(int i = 0; i < SENT_KEEP; i++) {
            if(app->sent[i].hash == h && ticks_ms(now - app->sent[i].tick) < REPEAT_MS) {
                copies++;
            }
        }
        if(copies >= 2) return "repeat: phones hide it";
    }
    return NULL;
}

// PROTOCOL.md 4: raw utf-8, v1, ttl 7, signed, broadcast
static void send_message(App* app, const char* text) {
    if(!connected(app) || !app->clock.known) {
        add_line(app, "not linked to a phone yet");
        return;
    }
    char why[32];
    const char* limit = spam_limit(app, text, why, sizeof(why));
    if(limit) {
        add_line(app, "%s", limit);
        return;
    }
    // a strictly increasing timestamp: iOS drops a resend with the same sender, time and type
    uint64_t ts = bc_clock_now_ms(&app->clock);
    if(ts <= app->last_tx_ts) ts = app->last_tx_ts + 1;
    app->last_tx_ts = ts;
    size_t len = bc_frame_build(
        BC_TYPE_MESSAGE, ts, app->ident.peer_id, (const uint8_t*)text, strlen(text),
        app->ident.sign_sk, app->tx, sizeof(app->tx));
    if(!len || !send_all(app, app->tx, len)) {
        add_line(app, "send failed");
        return;
    }
    app->tokens_ms -= REFILL_MS;
    app->sent[app->sent_next].hash = text_hash(text);
    app->sent[app->sent_next].tick = furi_get_tick();
    app->sent_next = (app->sent_next + 1) % SENT_KEEP;
    add_chat_line(app, CHAT_MESH, "me: %s", text);
}

static void draw(Canvas* canvas, void* model) {
    App* app = *(App**)model;
    canvas_clear(canvas);
    canvas_set_font(canvas, FontPrimary);
    // the chat on screen, * when another one has new lines
    char head[32];
    snprintf(
        head, sizeof(head), "%s%s%s", app->room == CHAT_MESH ? "#" : "@",
        app->room == CHAT_MESH ? "mesh" : app->nicks[app->room - 1].nick,
        app->unread & ~(1u << app->room) ? " *" : "");
    canvas_draw_str(canvas, 0, 9, head);
    canvas_set_font(canvas, FontSecondary);
    // links, and whether the utc offset is known yet (needed before sending anything). not the
    // bt service's status: with our second link it says advertising while the phone is connected
    snprintf(
        head, sizeof(head), "%s%s%s", app->subscribed ? "linked" : "adv",
        app->link_state == BcLinkUp ? "+1" : "",
        app->clock.known ? "" : " clk?");
    canvas_draw_str_aligned(canvas, 128, 0, AlignRight, AlignTop, head);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    // newest at the bottom, scroll moves the window back in time over this chat's rows
    uint8_t picked[VISIBLE], n = 0, skip = app->scroll;
    for(uint8_t back = 1; back <= app->row_count && n < VISIBLE; back++) {
        uint8_t idx = (app->row_next + ROWS - back) % ROWS;
        if(!row_shown(app, app->row_chat[idx])) continue;
        if(skip) {
            skip--;
            continue;
        }
        picked[n++] = idx;
    }
    for(uint8_t i = 0; i < n; i++) {
        canvas_draw_str(canvas, 0, 20 + i * 10, app->rows[picked[n - 1 - i]]);
    }
    if(app->scroll) canvas_draw_str_aligned(canvas, 128, 12, AlignRight, AlignTop, "^");
    furi_mutex_release(app->mutex);

    canvas_draw_line(canvas, 0, 53, 127, 53);
    snprintf(head, sizeof(head), "< %s >", presets[app->preset]);
    canvas_draw_str_aligned(canvas, 64, 63, AlignCenter, AlignBottom, head);
}

static void redraw(App* app) {
    view_get_model(app->chat);
    view_commit_model(app->chat, true);
}

// to the peer picked when the keyboard opened; without a session, starts one and sends on msg2.
// ponytail: one message waits at a time and nothing is resent; iOS keeps its own until acked
static void send_dm(App* app, const char* text) {
    const uint8_t* to = app->draft_peer;
    BcDm* dm = bc_dm_slot(app->dm, DM_SLOTS, to, false);
    if(dm && dm->ready) {
        send_dm_now(app, dm, text);
        return;
    }
    if(app->dm_pending.active) {
        add_chat_line(app, chat_of(app, to), "wait: still connecting to %s", nick_of(app, app->dm_pending.peer));
        return;
    }
    dm = bc_dm_slot(app->dm, DM_SLOTS, to, true);
    uint8_t e_sk[32], msg1[32];
    furi_hal_random_fill_buf(e_sk, sizeof(e_sk));
    size_t n = dm ? bc_dm_initiate(dm, app->ident.noise_sk, e_sk, to, msg1, sizeof(msg1)) : 0;
    memset(e_sk, 0, sizeof(e_sk));
    if(!n || !send_directed(app, BC_NOISE_HANDSHAKE, to, msg1, n)) {
        add_chat_line(app, chat_of(app, to), dm ? "send failed" : "too many private chats");
        return;
    }
    app->dm_pending.active = true;
    memcpy(app->dm_pending.peer, to, BC_ID_LEN);
    app->dm_pending.tick = furi_get_tick();
    strlcpy(app->dm_pending.text, text, sizeof(app->dm_pending.text));
    FURI_LOG_I(TAG, "private chat: connecting to %s", nick_of(app, to));
}

// the keyboard has no space key ('_' long-pressed gives one): in chat '_' is a space
static void on_typed(void* ctx) {
    App* app = ctx;
    for(char* c = app->draft; *c; c++) {
        if(*c == '_') *c = ' ';
    }
    char* t = app->draft;
    while(*t == ' ') t++;
    if(*t) app->draft_dm ? send_dm(app, t) : send_message(app, t);
    view_dispatcher_switch_to_view(app->vd, ViewChat);
}

// the preset as default text: ok on "save" sends it, the first key typed replaces it
static void open_keyboard(App* app, const char* header) {
    strlcpy(app->draft, presets[app->preset], sizeof(app->draft));
    text_input_reset(app->keyboard);
    strlcpy(app->dm_header, header, sizeof(app->dm_header));
    text_input_set_header_text(app->keyboard, app->dm_header);
    text_input_set_result_callback(app->keyboard, on_typed, app, app->draft, sizeof(app->draft), true);
    view_dispatcher_switch_to_view(app->vd, ViewKeyboard);
}

static void on_chat_pick(void* ctx, uint32_t index) {
    App* app = ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->room = index;
    app->scroll = 0;
    app->unread &= ~(1u << index);
    furi_mutex_release(app->mutex);
    view_dispatcher_switch_to_view(app->vd, ViewChat);
}

static void pick_chat(App* app) {
    submenu_reset(app->peers);
    submenu_set_header(app->peers, "chat");
    char label[24];
    snprintf(label, sizeof(label), "%s#mesh", app->unread & 1 ? "* " : "");
    submenu_add_item(app->peers, label, CHAT_MESH, on_chat_pick, app);
    for(size_t i = 0; i < NICKS; i++) {
        if(!app->nicks[i].nick[0]) continue;
        snprintf(
            label, sizeof(label), "%s@%s", app->unread >> (i + 1) & 1 ? "* " : "",
            app->nicks[i].nick);
        submenu_add_item(app->peers, label, i + 1, on_chat_pick, app);
    }
    submenu_set_selected_item(app->peers, app->room);
    view_dispatcher_switch_to_view(app->vd, ViewPeers);
}

static bool on_chat_input(InputEvent* ev, void* ctx) {
    App* app = ctx;
    bool long_ok = ev->type == InputTypeLong && ev->key == InputKeyOk;
    if(ev->type != InputTypeShort && ev->type != InputTypeRepeat && !long_ok) return false;
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    if(ev->key == InputKeyUp && app->scroll + VISIBLE < shown_rows(app)) app->scroll++;
    if(ev->key == InputKeyDown && app->scroll) app->scroll--;
    furi_mutex_release(app->mutex);
    if(ev->key == InputKeyLeft) app->preset = (app->preset + PRESETS - 1) % PRESETS;
    if(ev->key == InputKeyRight) app->preset = (app->preset + 1) % PRESETS;
    if((ev->type == InputTypeShort && ev->key == InputKeyOk) || long_ok) {
        if(long_ok) {
            pick_chat(app);
        } else if(app->room == CHAT_MESH) {
            app->draft_dm = false;
            open_keyboard(app, "#mesh (_ = space)");
        } else {
            // the recipient is fixed now, whatever happens while typing
            const Nick* n = &app->nicks[app->room - 1];
            memcpy(app->draft_peer, n->id, BC_ID_LEN);
            app->draft_dm = true;
            char header[40];
            snprintf(header, sizeof(header), "@%s (_ = space)", n->nick);
            open_keyboard(app, header);
        }
    }
    if(ev->key == InputKeyBack) return false; // leaves through the navigation callback
    return true; // the next tick redraws what changed
}

static uint32_t back_to_chat(void* ctx) {
    UNUSED(ctx);
    return ViewChat;
}

static bool on_navigation(void* ctx) {
    UNUSED(ctx);
    return false; // back on the chat view quits
}

// every 50 ms on the gui thread: frames from the ble thread, periodic announces, redraw
static void on_tick(void* ctx) {
    App* app = ctx;
    // after the phone's own (verified) announce taught us the clock, or right away if it is
    // known from an earlier run; every 10 s after that, iOS forgets a peer 60 s after lastSeen
    if(connected(app) && app->clock.known &&
       (int32_t)(furi_get_tick() - app->next_announce) >= 0) {
        send_announce(app);
        app->next_announce = furi_get_tick() + furi_ms_to_ticks(10000);
    }
    if(app->dm_pending.active && furi_get_tick() - app->dm_pending.tick > furi_ms_to_ticks(DM_WAIT_MS)) {
        app->dm_pending.active = false;
        add_chat_line(app, chat_of(app, app->dm_pending.peer), "no answer, not sent");
        BcDm* dm = bc_dm_slot(app->dm, DM_SLOTS, app->dm_pending.peer, false);
        if(dm && !dm->ready) memset(dm, 0, sizeof(*dm)); // frees the slot
    }
    bc_link_tick(app->link);
    BcLinkState ls = bc_link_state(app->link);
    if(ls != app->link_state && (ls == BcLinkUp || app->link_state == BcLinkUp)) {
        FURI_LOG_I(TAG, "relay link %s", ls == BcLinkUp ? "up" : "down"); // the title shows +1
        if(ls == BcLinkUp) app->next_announce = furi_get_tick(); // say hello on it too
    }
    app->link_state = ls;
    RxItem* item = app->item;
    while(furi_message_queue_get(app->rx, item, 0) == FuriStatusOk) {
        if(item->type == BcSvcEventFrame) {
            handle_frame(app, item->data, item->len, item->link);
        } else if(item->type == RX_LINK_DOWN) {
            memset(app->direct[1], 0, BC_ID_LEN);
        } else if(item->type == BcSvcEventSubscribed) {
            app->subscribed = item->len;
            if(!item->len) memset(app->direct[0], 0, BC_ID_LEN);
            app->next_announce = furi_get_tick(); // announce as soon as the clock allows
            FURI_LOG_I(TAG, "phone %s", item->len ? "subscribed" : "unsubscribed"); // title: linked
        } else if(item->type == BcSvcEventMtu) {
            app->mtu = item->len;
        }
    }
    // only on change: a draw takes about 5 ms, and an update that lands during one makes
    // view_port_update wait past its 2 ms ("ViewPort lockup"). after a slow tick (signature
    // checks) the queued ticks run back to back and would land right in the last draw
    uint64_t look = app->row_next | app->row_count << 8 | app->scroll << 16 | app->preset << 24 |
                    (uint64_t)app->subscribed << 40 |
                    (uint64_t)(app->link_state == BcLinkUp) << 41 |
                    (uint64_t)app->clock.known << 42 | (uint64_t)app->room << 43 |
                    (uint64_t)(app->unread != 0) << 51 | (uint64_t)app->marks << 52;
    if(look != app->shown) {
        app->shown = look;
        redraw(app);
    }
}

int32_t bitchat_main(void* p) {
    UNUSED(p);
    App* app = malloc(sizeof(App)); // zeroed by furi malloc
    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->rx = furi_message_queue_alloc(RX_DEPTH, sizeof(RxItem));
    app->item = malloc(sizeof(RxItem));
    app->tokens_ms = BURST * REFILL_MS;
    app->tokens_at = furi_get_tick();

    app->ble_item = malloc(sizeof(RxItem));
    app->storage = furi_record_open(RECORD_STORAGE);
    furi_check(bc_identity_load(app->storage, &app->ident));
    bc_clock_load(app->storage, &app->clock);
    FURI_LOG_I(
        TAG, "identity %02x%02x%02x%02x%02x%02x%02x%02x%s", app->ident.peer_id[0],
        app->ident.peer_id[1], app->ident.peer_id[2], app->ident.peer_id[3], app->ident.peer_id[4],
        app->ident.peer_id[5], app->ident.peer_id[6], app->ident.peer_id[7],
        app->ident.created ? " (new)" : "");

    app->vd = view_dispatcher_alloc();
    view_dispatcher_set_event_callback_context(app->vd, app);
    view_dispatcher_set_navigation_event_callback(app->vd, on_navigation);
    view_dispatcher_set_tick_event_callback(app->vd, on_tick, furi_ms_to_ticks(50));
    app->chat = view_alloc();
    view_set_context(app->chat, app);
    view_allocate_model(app->chat, ViewModelTypeLockFree, sizeof(App*));
    *(App**)view_get_model(app->chat) = app;
    view_commit_model(app->chat, false);
    view_set_draw_callback(app->chat, draw);
    view_set_input_callback(app->chat, on_chat_input);
    view_dispatcher_add_view(app->vd, ViewChat, app->chat);
    app->keyboard = text_input_alloc();
    view_set_previous_callback(text_input_get_view(app->keyboard), back_to_chat);
    view_dispatcher_add_view(app->vd, ViewKeyboard, text_input_get_view(app->keyboard));
    app->peers = submenu_alloc();
    view_set_previous_callback(submenu_get_view(app->peers), back_to_chat);
    view_dispatcher_add_view(app->vd, ViewPeers, submenu_get_view(app->peers));
    Gui* gui = furi_record_open(RECORD_GUI);
    view_dispatcher_attach_to_gui(app->vd, gui, ViewDispatcherTypeFullscreen);
    view_dispatcher_switch_to_view(app->vd, ViewChat);

    Bt* bt = furi_record_open(RECORD_BT);
    bt_disconnect(bt);
    furi_delay_ms(200); // let core2 flush its nvm, as the hid app does
    bt_keys_storage_set_storage_path(bt, KEYS_PATH);
    BcProfileParams params = {.callback = on_svc, .context = app};
    app->profile = bt_profile_start(bt, bc_profile, &params);
    furi_check(app->profile);
    furi_hal_bt_start_advertising();
    app->link = bc_link_alloc(on_link, app);

    view_dispatcher_run(app->vd);

    bc_link_free(app->link);
    bt_disconnect(bt);
    furi_delay_ms(200);
    bt_keys_storage_set_default_path(bt);
    furi_check(bt_profile_restore_default(bt));
    furi_record_close(RECORD_BT);

    view_dispatcher_remove_view(app->vd, ViewChat);
    view_dispatcher_remove_view(app->vd, ViewKeyboard);
    view_dispatcher_remove_view(app->vd, ViewPeers);
    submenu_free(app->peers);
    view_dispatcher_free(app->vd);
    view_free(app->chat);
    text_input_free(app->keyboard);
    furi_record_close(RECORD_GUI);
    furi_record_close(RECORD_STORAGE);
    if(app->rx_dropped) FURI_LOG_W(TAG, "dropped %lu rx events", app->rx_dropped);
    free(app->item);
    free(app->ble_item);
    memset(&app->ident, 0, sizeof(app->ident)); // secret keys
    memset(app->dm, 0, sizeof(app->dm));
    memset(&app->dm_pending, 0, sizeof(app->dm_pending));
    furi_message_queue_free(app->rx);
    furi_mutex_free(app->mutex);
    free(app);
    return 0;
}
