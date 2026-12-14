#pragma once
#include "dm.h"

// Call immediately after sending a handshake packet. A completed local
// handshake is usable only if the final packet was accepted for transmission.
bool bc_session_sent(BcDm* dm, bool sent, uint32_t now);
void bc_session_expire(BcDm* dm, uint32_t now, uint32_t timeout);
