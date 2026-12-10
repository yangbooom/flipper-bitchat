// bc_sha256 for the device: mbedtls is linked into the fap (application.fam fap_libs)
#include "proto.h"

#include <mbedtls/sha256.h>

void bc_sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    mbedtls_sha256(data, len, out, 0);
}
