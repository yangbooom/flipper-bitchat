#include "ident.h"
#include "lib/monocypher/monocypher-ed25519.h"

#include <furi_hal_crypto.h>
#include <furi_hal_random.h>
#include <furi_hal_rtc.h>
#include <string.h>

#define TAG        "bitchat"
#define IDENT_PATH APP_DATA_PATH("identity")
#define BAD_PATH   APP_DATA_PATH("identity.bad")
#define CLOCK_PATH APP_DATA_PATH("clock")
#define SLOT       FURI_HAL_CRYPTO_ENCLAVE_UNIQUE_KEY_SLOT
#define SECRET_LEN 64 // x25519 secret || ed25519 seed, a multiple of the aes block

// file: iv(16) | secrets encrypted with the device-unique enclave key (64) | peer id (8).
// the key never leaves this Flipper, so a copied sd card does not leak the identity.
typedef struct {
    uint8_t iv[16];
    uint8_t secret[SECRET_LEN];
    uint8_t peer_id[BC_ID_LEN];
} IdentFile;

static bool enclave(bool encrypt, const uint8_t* iv, const uint8_t* in, uint8_t* out) {
    if(!furi_hal_crypto_enclave_ensure_key(SLOT)) return false;
    if(!furi_hal_crypto_enclave_load_key(SLOT, iv)) return false;
    bool ok = encrypt ? furi_hal_crypto_encrypt(in, out, SECRET_LEN) :
                        furi_hal_crypto_decrypt(in, out, SECRET_LEN);
    furi_hal_crypto_enclave_unload_key(SLOT);
    return ok;
}

static void derive(BcIdentity* id, const uint8_t secret[SECRET_LEN]) {
    uint8_t seed[32];
    memcpy(id->noise_sk, secret, 32);
    memcpy(seed, &secret[32], 32);
    crypto_x25519_public_key(id->noise_pk, id->noise_sk);
    crypto_ed25519_key_pair(id->sign_sk, id->sign_pk, seed); // wipes seed
    bc_peer_id(id->noise_pk, id->peer_id);
}

static bool load(Storage* storage, BcIdentity* id) {
    IdentFile f;
    File* file = storage_file_alloc(storage);
    bool read = storage_file_open(file, IDENT_PATH, FSAM_READ, FSOM_OPEN_EXISTING) &&
                storage_file_read(file, &f, sizeof(f)) == sizeof(f);
    storage_file_close(file);
    storage_file_free(file);
    if(!read) return false;

    uint8_t secret[SECRET_LEN];
    bool ok = enclave(false, f.iv, f.secret, secret);
    if(ok) {
        derive(id, secret);
        // wrong device or damaged file: decrypts to garbage, caught by the stored peer id
        ok = memcmp(id->peer_id, f.peer_id, BC_ID_LEN) == 0;
    }
    crypto_wipe(secret, sizeof(secret));
    return ok;
}

static bool create(Storage* storage, BcIdentity* id) {
    IdentFile f;
    uint8_t secret[SECRET_LEN];
    furi_hal_random_fill_buf(secret, sizeof(secret));
    furi_hal_random_fill_buf(f.iv, sizeof(f.iv));
    derive(id, secret);
    memcpy(f.peer_id, id->peer_id, BC_ID_LEN);
    bool ok = enclave(true, f.iv, secret, f.secret);
    crypto_wipe(secret, sizeof(secret));
    if(!ok) return false;

    File* file = storage_file_alloc(storage);
    ok = storage_file_open(file, IDENT_PATH, FSAM_WRITE, FSOM_CREATE_ALWAYS) &&
         storage_file_write(file, &f, sizeof(f)) == sizeof(f);
    storage_file_close(file);
    storage_file_free(file);
    id->created = true;
    return ok;
}

bool bc_identity_load(Storage* storage, BcIdentity* id) {
    memset(id, 0, sizeof(*id));
    if(load(storage, id)) return true;
    if(storage_common_exists(storage, IDENT_PATH)) {
        // never overwrite an identity silently: keep the old file aside
        FURI_LOG_E(TAG, "identity unreadable, kept as identity.bad");
        storage_common_remove(storage, BAD_PATH);
        storage_common_rename(storage, IDENT_PATH, BAD_PATH);
    }
    return create(storage, id);
}

void bc_clock_load(Storage* storage, BcClock* clock) {
    memset(clock, 0, sizeof(*clock));
    File* file = storage_file_alloc(storage);
    char buf[16] = {0};
    if(storage_file_open(file, CLOCK_PATH, FSAM_READ, FSOM_OPEN_EXISTING) &&
       storage_file_read(file, buf, sizeof(buf) - 1) > 0) {
        clock->offset_s = atoi(buf);
        clock->known = true;
    }
    storage_file_close(file);
    storage_file_free(file);
}

void bc_clock_learn(Storage* storage, BcClock* clock, uint64_t frame_ts_ms) {
    int64_t delta = (int64_t)(frame_ts_ms / 1000) - (int64_t)furi_hal_rtc_get_timestamp();
    if(delta < -31536000 || delta > 31536000) return; // over a year off: not a clock we can use
    int32_t offset = (int32_t)delta;
    int32_t drift = offset - clock->offset_s;
    if(clock->known && drift > -10 && drift < 10) return;
    // ponytail: trusts the newest verified frame. a replayed old signed frame can pull the clock
    // back until the next live one; check it against the last accepted timestamp if that matters
    clock->offset_s = offset;
    clock->known = true;
    File* file = storage_file_alloc(storage);
    if(storage_file_open(file, CLOCK_PATH, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        char buf[16];
        int n = snprintf(buf, sizeof(buf), "%ld", (long)offset);
        storage_file_write(file, buf, n);
    }
    storage_file_close(file);
    storage_file_free(file);
    FURI_LOG_I(TAG, "clock offset %ld s", (long)offset);
}

uint64_t bc_clock_now_ms(const BcClock* clock) {
    return ((uint64_t)furi_hal_rtc_get_timestamp() + clock->offset_s) * 1000;
}
