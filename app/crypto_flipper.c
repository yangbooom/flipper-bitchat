// bc_sha256 for the device: mbedtls is linked into the fap (application.fam fap_libs)
#include "noise.h"
#include "proto.h"

#include <mbedtls/sha256.h>

void bc_sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    mbedtls_sha256(data, len, out, 0);
}

void bc_sha256_2(const uint8_t* a, size_t alen, const uint8_t* b, size_t blen, uint8_t out[32]) {
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    mbedtls_sha256_starts(&c, 0);
    mbedtls_sha256_update(&c, a, alen);
    if(blen) mbedtls_sha256_update(&c, b, blen);
    mbedtls_sha256_finish(&c, out);
    mbedtls_sha256_free(&c);
}
