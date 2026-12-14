#include "session.h"
#include "lib/monocypher/monocypher.h"

static void cancel(BcDm* dm) {
    // A responder may still have a working transport during a rekey.
    if(dm->ready && dm->state == BcDmWaitMsg3) {
        crypto_wipe(&dm->hs, sizeof(dm->hs));
        dm->state = BcDmNone;
    } else {
        crypto_wipe(dm, sizeof(*dm));
    }
}

bool bc_session_sent(BcDm* dm, bool sent, uint32_t now) {
    if(!sent) {
        cancel(dm);
        return false;
    }
    dm->started = now;
    return true;
}

void bc_session_expire(BcDm* dm, uint32_t now, uint32_t timeout) {
    if(dm->state != BcDmNone && now - dm->started >= timeout) cancel(dm);
}
