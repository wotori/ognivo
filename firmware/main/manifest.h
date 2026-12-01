#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { uint32_t size, epoch; uint8_t sha[32]; char version[32]; } manifest_t;
bool manifest_verify(const char *jws, const char *public_pem, const char *next_pem, const char *expected_release, manifest_t *out);
bool verify_p256_signature(const char *pem, const uint8_t *signed_bytes, size_t len, const uint8_t raw[64]);
bool p256_public_key_distinct(const char *pem, const char *excluded);
