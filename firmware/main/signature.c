#include "manifest.h"
#include <string.h>
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"

static bool parse_p256(mbedtls_pk_context *key, const char *pem)
{
    return *pem
        && mbedtls_pk_parse_public_key(key, (const unsigned char *)pem, strlen(pem) + 1) == 0
        && mbedtls_pk_can_do(key, MBEDTLS_PK_ECDSA)
        && mbedtls_pk_ec(*key)
        && mbedtls_ecp_keypair_get_group_id(mbedtls_pk_ec(*key)) == MBEDTLS_ECP_DP_SECP256R1;
}

static int public_der(const char *pem, uint8_t *der, size_t capacity)
{
    mbedtls_pk_context key;
    mbedtls_pk_init(&key);
    const int length = parse_p256(&key, pem) ? mbedtls_pk_write_pubkey_der(&key, der, capacity) : -1;
    mbedtls_pk_free(&key);
    return length;
}

bool p256_public_key_distinct(const char *pem, const char *excluded)
{
    uint8_t first[128], second[128];
    const int length = public_der(pem, first, sizeof(first));
    if (length <= 0) return false;
    // The clock key is optional. An unusable key cannot authenticate time.
    const int other = public_der(excluded, second, sizeof(second));
    return length != other || memcmp(first + sizeof(first) - length, second + sizeof(second) - other, length) != 0;
}

/* mbedTLS принимает DER-подпись. ES256 передаёт два 32-байтовых числа JWS. */
static size_t der_integer(const uint8_t *raw, uint8_t *out)
{
    unsigned first = 0;
    while (first < 31 && raw[first] == 0) first++;
    size_t size = 32 - first;
    bool pad = (raw[first] & 0x80) != 0;
    out[0] = 2;
    out[1] = size + pad;
    if (pad) out[2] = 0;
    memcpy(out + 2 + pad, raw + first, size);
    return 2 + pad + size;
}

bool verify_p256_signature(const char *pem, const uint8_t *signed_bytes, size_t len, const uint8_t raw[64])
{
    uint8_t digest[32], der[72];
    size_t r = der_integer(raw, der + 2);
    size_t s = der_integer(raw + 32, der + 2 + r);
    der[0] = 0x30;
    der[1] = r + s;
    mbedtls_pk_context key;
    mbedtls_pk_init(&key);
    bool ok = mbedtls_sha256(signed_bytes, len, digest, 0) == 0
        && parse_p256(&key, pem)
        && mbedtls_pk_verify(&key, MBEDTLS_MD_SHA256, digest, sizeof(digest), der, 2 + r + s) == 0;
    mbedtls_pk_free(&key);
    return ok;
}
