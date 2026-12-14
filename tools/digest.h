#pragma once
#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
#else
#define OPENSSL_API_COMPAT 0x10100000L
#include <openssl/sha.h>
#define CC_LONG unsigned int
#define CC_SHA256 SHA256
#define CC_SHA256_CTX SHA256_CTX
#define CC_SHA256_Init SHA256_Init
#define CC_SHA256_Update SHA256_Update
#define CC_SHA256_Final SHA256_Final
#endif
