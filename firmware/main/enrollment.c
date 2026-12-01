#include "identity.h"
#include "esp_http_client.h"
#include "esp_random.h"
#include "mbedtls/ecp.h"
#include "mbedtls/oid.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/x509_csr.h"
#include "nvs.h"
#include "nvs_flash.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAMESPACE "enrollment"
#define KEY_SIZE 512
#define CERT_SIZE sizeof(unit.client_cert)

typedef struct {
    char certificate[CERT_SIZE];
    unsigned char key[KEY_SIZE];
} credential_t;

bool enrollment_factory_enabled(void)
{
    size_t digits = strspn(unit.enroll_port, "0123456789");
    unsigned long port = strtoul(unit.enroll_port, NULL, 10);
    size_t hostname = strspn(unit.relay_host,
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-");
    return digits && !unit.enroll_port[digits] && port > 0 && port <= 65535
        && hostname && !unit.relay_host[hostname];
}

bool enrollment_has_client(void)
{
    return unit.client_cert[0] && unit.client_key[0];
}

static esp_err_t open_storage(nvs_open_mode_t mode, nvs_handle_t *handle)
{
    return nvs_open_from_partition("runtime", NAMESPACE, mode, handle);
}

static bool read_active(credential_t *bundle)
{
    nvs_handle_t handle;
    if (open_storage(NVS_READONLY, &handle) != ESP_OK) return false;
    size_t length = sizeof(*bundle);
    esp_err_t status = nvs_get_blob(handle, "active_v1", bundle, &length);
    nvs_close(handle);
    return status == ESP_OK && length == sizeof(*bundle)
        && bundle->certificate[0] && bundle->key[0]
        && memchr(bundle->certificate, 0, sizeof(bundle->certificate))
        && memchr(bundle->key, 0, sizeof(bundle->key));
}

// Only boot writes the connection credentials used by WSS.
void enrollment_restore(void)
{
    if (!enrollment_factory_enabled() || enrollment_has_client()
        || nvs_flash_init_partition("runtime") != ESP_OK) return;
    credential_t *bundle = malloc(sizeof(*bundle));
    if (!bundle) return;
    if (read_active(bundle)) {
        memcpy(unit.client_cert, bundle->certificate, sizeof(bundle->certificate));
        memcpy(unit.client_key, bundle->key, sizeof(bundle->key));
    }
    mbedtls_platform_zeroize(bundle, sizeof(*bundle));
    free(bundle);
}

static int random_bytes(void *context, unsigned char *out, size_t length)
{
    (void)context;
    // The service window runs the Wi-Fi AP. The board enables its alternate
    // hardware entropy source when the AP is stopped.
    esp_fill_random(out, length);
    return 0;
}

static bool candidate_key(nvs_handle_t handle, mbedtls_pk_context *key,
                          unsigned char pem[KEY_SIZE], bool create)
{
    size_t length = KEY_SIZE;
    esp_err_t status = nvs_get_blob(handle, "pending_v1", pem, &length);
    if (status == ESP_OK) {
        return length > 1 && !pem[length - 1]
            && mbedtls_pk_parse_key(key, pem, length, NULL, 0, random_bytes, NULL) == 0;
    }
    if (status != ESP_ERR_NVS_NOT_FOUND || !create) return false;
    return mbedtls_pk_setup(key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) == 0
        && mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(*key),
                               random_bytes, NULL) == 0
        && mbedtls_pk_write_key_pem(key, pem, KEY_SIZE) == 0
        && nvs_set_blob(handle, "pending_v1", pem, strlen((const char *)pem) + 1) == ESP_OK
        && nvs_commit(handle) == ESP_OK;
}

bool enrollment_csr(unsigned char *output, size_t capacity)
{
    nvs_handle_t handle;
    if (open_storage(NVS_READWRITE, &handle) != ESP_OK) return false;
    unsigned char pem[KEY_SIZE];
    mbedtls_pk_context key;
    mbedtls_pk_init(&key);
    mbedtls_x509write_csr csr;
    mbedtls_x509write_csr_init(&csr);
    mbedtls_x509write_csr_set_md_alg(&csr, MBEDTLS_MD_SHA256);
    mbedtls_x509write_csr_set_key(&csr, &key);
    bool ok = candidate_key(handle, &key, pem, true)
        && mbedtls_x509write_csr_set_subject_name(&csr, "CN=Ognivo") == 0
        && mbedtls_x509write_csr_pem(&csr, output, capacity, random_bytes, NULL) == 0;
    mbedtls_x509write_csr_free(&csr);
    mbedtls_pk_free(&key);
    mbedtls_platform_zeroize(pem, sizeof(pem));
    nvs_close(handle);
    return ok;
}

static bool matches_device(const mbedtls_x509_crt *leaf)
{
    const mbedtls_x509_buf *name = &leaf->subject_alt_names.buf;
    const char prefix[] = "urn:uuid:";
    return !leaf->subject_alt_names.next && name->p
        && name->tag == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_X509_SAN_UNIFORM_RESOURCE_IDENTIFIER)
        && name->len == sizeof(prefix) - 1 + strlen(unit.id)
        && !memcmp(name->p, prefix, sizeof(prefix) - 1)
        && !memcmp(name->p + sizeof(prefix) - 1, unit.id, strlen(unit.id));
}

// Return 1 for persisted credentials, 0 for an invalid bundle or -1 for storage failure.
int enrollment_install(const char *certificate, const char *chain)
{
    size_t leaf_size = strlen(certificate), chain_size = strlen(chain);
    if (!leaf_size || leaf_size + chain_size + 2 > CERT_SIZE) return 0;
    credential_t *bundle = calloc(1, sizeof(*bundle));
    if (!bundle) return -1;
    memcpy(bundle->certificate, certificate, leaf_size);
    if (chain_size) {
        bundle->certificate[leaf_size] = '\n';
        memcpy(bundle->certificate + leaf_size + 1, chain, chain_size);
    }
    mbedtls_x509_crt leaf, roots;
    mbedtls_pk_context key;
    mbedtls_x509_crt_init(&leaf);
    mbedtls_x509_crt_init(&roots);
    mbedtls_pk_init(&key);
    uint32_t flags = 0;
    nvs_handle_t handle;
    int result = -1;
    if (open_storage(NVS_READWRITE, &handle) == ESP_OK) {
        if (candidate_key(handle, &key, bundle->key, false)) {
            const bool valid =
                mbedtls_x509_crt_parse(&leaf, (const unsigned char *)bundle->certificate,
                                      strlen(bundle->certificate) + 1) == 0
                && mbedtls_x509_crt_parse(&roots, (const unsigned char *)unit.ca,
                                          strlen(unit.ca) + 1) == 0
                && matches_device(&leaf)
                && mbedtls_x509_crt_has_ext_type(&leaf, MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE)
                && mbedtls_x509_crt_check_extended_key_usage(&leaf, MBEDTLS_OID_CLIENT_AUTH,
                                                              MBEDTLS_OID_SIZE(MBEDTLS_OID_CLIENT_AUTH)) == 0
                && mbedtls_pk_check_pair(&leaf.pk, &key, random_bytes, NULL) == 0
                && mbedtls_x509_crt_verify(&leaf, &roots, NULL, NULL, &flags, NULL, NULL) == 0;
            result = !valid ? 0 :
                (nvs_set_blob(handle, "active_v1", bundle, sizeof(*bundle)) == ESP_OK
                 && nvs_commit(handle) == ESP_OK ? 1 : -1);
            if (result == 1 && nvs_erase_key(handle, "pending_v1") == ESP_OK) nvs_commit(handle);
        }
        nvs_close(handle);
    }
    mbedtls_pk_free(&key);
    mbedtls_x509_crt_free(&roots);
    mbedtls_x509_crt_free(&leaf);
    mbedtls_platform_zeroize(bundle, sizeof(*bundle));
    free(bundle);
    return result;
}

typedef struct {
    unsigned char *data;
    size_t length, capacity;
    bool overflow;
} response_t;

static esp_err_t collect_response(esp_http_client_event_t *event)
{
    if (event->event_id != HTTP_EVENT_ON_DATA || event->data_len <= 0) return ESP_OK;
    response_t *out = event->user_data;
    size_t length = (size_t)event->data_len;
    if (length > out->capacity - out->length) {
        out->overflow = true;
        return ESP_FAIL;
    }
    memcpy(out->data + out->length, event->data, length);
    out->length += length;
    return ESP_OK;
}

int enrollment_https(const char *body, size_t length,
                     unsigned char *output, size_t capacity, size_t *received)
{
    char url[192];
    int size = snprintf(url, sizeof(url), "https://%s:%s/device/v1/enroll",
                        unit.relay_host, unit.enroll_port);
    if (size <= 0 || (size_t)size >= sizeof(url)) return -1;
    response_t response = {.data = output, .capacity = capacity};
    const esp_http_client_config_t config = {
        .url = url,
        .cert_pem = unit.ca,
        .method = HTTP_METHOD_POST,
        .timeout_ms = 4000,
        .disable_auto_redirect = true,
        .max_authorization_retries = -1,
        .event_handler = collect_response,
        .user_data = &response,
    };
    esp_http_client_handle_t client = esp_http_client_init(&config);
    if (!client) return -1;
    int status = -1;
    if (esp_http_client_set_header(client, "Content-Type", "application/json") == ESP_OK
        && esp_http_client_set_post_field(client, body, (int)length) == ESP_OK
        && esp_http_client_perform(client) == ESP_OK && !response.overflow) {
        status = esp_http_client_get_status_code(client);
        *received = response.length;
    }
    esp_http_client_cleanup(client);
    return status;
}
