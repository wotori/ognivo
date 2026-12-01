#include "board.h"
#include "identity.h"
#include "network_dns.h"
#include "esp_http_client.h"
#include "lwip/sockets.h"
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
#include <strings.h>

#define NAMESPACE "enrollment"
#define KEY_SIZE 512
#define CERT_SIZE sizeof(unit.client_cert)

typedef struct {
    char certificate[CERT_SIZE];
    unsigned char key[KEY_SIZE];
} credential_t;

static bool has_client;
extern bool service_random(unsigned char *out, size_t length);
extern void diagnostic_client_certificate_changed(const char *pem);
static bool matches_device(const mbedtls_x509_crt *leaf);

static bool enabled_port(const char *port)
{
    size_t digits = strspn(port, "0123456789");
    unsigned long value = strtoul(port, NULL, 10);
    size_t hostname = strspn(unit.relay_host,
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-");
    return digits && !port[digits] && value > 0 && value <= 65535
        && hostname && !unit.relay_host[hostname];
}

bool enrollment_factory_enabled(void) { return enabled_port(unit.enroll_port); }
bool rotation_factory_enabled(void) { return enabled_port(unit.renew_port); }
bool rotation_endpoint(const char *host, uint16_t port)
{
    return rotation_factory_enabled() && strcasecmp(host, unit.relay_host) == 0
        && port == strtoul(unit.relay_port, NULL, 10);
}
bool enrollment_has_client(void) { return has_client; }

typedef struct {
    char id[37];
    unsigned char pem[KEY_SIZE];
} rotation_key_t;

typedef struct {
    int64_t expires;
    char id[37];
    uint8_t attempts, confirming;
    credential_t bundle;
} rotation_trial_t;

void enrollment_credentials(const void *candidate, const char **certificate, const char **key)
{
    // The WSS task owns trial records and closes their transports before freeing them.
    const rotation_trial_t *trial = candidate;
    *certificate = trial ? trial->bundle.certificate : unit.client_cert;
    *key = trial ? (const char *)trial->bundle.key : unit.client_key;
}

static esp_err_t open_storage(nvs_open_mode_t mode, nvs_handle_t *handle)
{
    return nvs_open_from_partition("runtime", NAMESPACE, mode, handle);
}

static bool valid_bundle(const credential_t *bundle)
{
    if (!bundle->certificate[0] || !bundle->key[0]
        || !memchr(bundle->certificate, 0, sizeof(bundle->certificate))
        || !memchr(bundle->key, 0, sizeof(bundle->key))) return false;
    mbedtls_x509_crt certificate;
    mbedtls_x509_crt_init(&certificate);
    bool ok = mbedtls_x509_crt_parse(&certificate, (const unsigned char *)bundle->certificate,
                                    strlen(bundle->certificate) + 1) == 0
        && matches_device(&certificate);
    mbedtls_x509_crt_free(&certificate);
    return ok;
}

static bool read_active(credential_t *bundle)
{
    nvs_handle_t handle;
    if (open_storage(NVS_READONLY, &handle) != ESP_OK) return false;
    size_t length = sizeof(*bundle);
    esp_err_t status = nvs_get_blob(handle, "active_v1", bundle, &length);
    nvs_close(handle);
    return status == ESP_OK && length == sizeof(*bundle) && valid_bundle(bundle);
}

// Restore the last committed pair before starting any network service.
void enrollment_restore(void)
{
    has_client = unit.client_cert[0] && unit.client_key[0];
    if ((!enrollment_factory_enabled() && !rotation_factory_enabled())
        || nvs_flash_init_partition("runtime") != ESP_OK) return;
    credential_t *bundle = malloc(sizeof(*bundle));
    if (!bundle) return;
    if (read_active(bundle)) {
        memcpy(unit.client_cert, bundle->certificate, sizeof(bundle->certificate));
        memcpy(unit.client_key, bundle->key, sizeof(bundle->key));
        has_client = true;
    }
    mbedtls_platform_zeroize(bundle, sizeof(*bundle));
    free(bundle);
}

static int random_bytes(void *context, unsigned char *out, size_t length)
{
    (void)context;
    return service_random(out, length) ? 0 : -1;
}

static bool generate_key(mbedtls_pk_context *key, unsigned char pem[KEY_SIZE])
{
    return mbedtls_pk_setup(key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) == 0
        && mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(*key),
                              random_bytes, NULL) == 0
        && mbedtls_pk_write_key_pem(key, pem, KEY_SIZE) == 0;
}

static bool load_key(mbedtls_pk_context *key, const unsigned char *pem, size_t length)
{
    return length > 1 && !pem[length - 1]
        && mbedtls_pk_parse_key(key, pem, length, NULL, 0, random_bytes, NULL) == 0;
}

static bool load_rotation_key(nvs_handle_t handle, const char *id,
                              mbedtls_pk_context *key, unsigned char pem[KEY_SIZE], bool create)
{
    rotation_key_t saved = {0};
    size_t length = sizeof(saved);
    esp_err_t status = nvs_get_blob(handle, "rot_key_v1", &saved, &length);
    bool ok = false;
    if (status == ESP_OK && length != sizeof(saved)) {
        mbedtls_platform_zeroize(&saved, sizeof(saved));
        return false;
    }
    if (status == ESP_OK && memcmp(saved.id, id, sizeof(saved.id)) == 0) {
        size_t size = strnlen((const char *)saved.pem, sizeof(saved.pem));
        ok = size < sizeof(saved.pem) && load_key(key, saved.pem, size + 1);
        if (ok) memcpy(pem, saved.pem, sizeof(saved.pem));
    } else if (create && (status == ESP_OK || status == ESP_ERR_NVS_NOT_FOUND)) {
        memset(&saved, 0, sizeof(saved));
        memcpy(saved.id, id, sizeof(saved.id));
        ok = generate_key(key, saved.pem)
            && nvs_set_blob(handle, "rot_key_v1", &saved, sizeof(saved)) == ESP_OK
            && nvs_commit(handle) == ESP_OK;
        if (ok) memcpy(pem, saved.pem, sizeof(saved.pem));
    }
    mbedtls_platform_zeroize(&saved, sizeof(saved));
    return ok;
}

static bool candidate_key(nvs_handle_t handle, const char *id, mbedtls_pk_context *key,
                          unsigned char pem[KEY_SIZE], bool create)
{
    if (id) return load_rotation_key(handle, id, key, pem, create);
    size_t length = KEY_SIZE;
    esp_err_t status = nvs_get_blob(handle, "pending_v1", pem, &length);
    if (status == ESP_OK) {
        return load_key(key, pem, length);
    }
    if (status != ESP_ERR_NVS_NOT_FOUND || !create) return false;
    return generate_key(key, pem)
        && nvs_set_blob(handle, "pending_v1", pem, strlen((const char *)pem) + 1) == ESP_OK
        && nvs_commit(handle) == ESP_OK;
}

static bool write_csr(const char *id, unsigned char *output, size_t capacity)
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
    bool ok = candidate_key(handle, id, &key, pem, true)
        && mbedtls_x509write_csr_set_subject_name(&csr, "CN=Ognivo") == 0
        && mbedtls_x509write_csr_pem(&csr, output, capacity, random_bytes, NULL) == 0;
    mbedtls_x509write_csr_free(&csr);
    mbedtls_pk_free(&key);
    mbedtls_platform_zeroize(pem, sizeof(pem));
    nvs_close(handle);
    return ok;
}

bool enrollment_csr(unsigned char *output, size_t capacity) { return write_csr(NULL, output, capacity); }
bool rotation_csr(const char *id, unsigned char *output, size_t capacity) { return write_csr(id, output, capacity); }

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
static int install(const char *id, int64_t expires, const char *certificate, const char *chain)
{
    size_t leaf_size = strlen(certificate), chain_size = strlen(chain);
    if (!leaf_size || leaf_size + chain_size + 2 > CERT_SIZE) return 0;
    rotation_trial_t *trial = calloc(1, sizeof(*trial));
    if (!trial) return -1;
    credential_t *bundle = &trial->bundle;
    if (id) {
        memcpy(trial->id, id, sizeof(trial->id));
        trial->expires = expires;
    }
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
        if (candidate_key(handle, id, &key, bundle->key, false)) {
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
            if (!valid) {
                result = 0;
            } else {
                esp_err_t stored = id ? nvs_set_blob(handle, "rot_trial_v1", trial, sizeof(*trial))
                                      : nvs_set_blob(handle, "active_v1", bundle, sizeof(*bundle));
                result = stored == ESP_OK && nvs_commit(handle) == ESP_OK ? 1 : -1;
                if (result == 1 && !id && nvs_erase_key(handle, "pending_v1") == ESP_OK) nvs_commit(handle);
            }
        }
        nvs_close(handle);
    }
    mbedtls_pk_free(&key);
    mbedtls_x509_crt_free(&roots);
    mbedtls_x509_crt_free(&leaf);
    mbedtls_platform_zeroize(trial, sizeof(*trial));
    free(trial);
    return result;
}

int enrollment_install(const char *certificate, const char *chain)
{
    return install(NULL, 0, certificate, chain);
}

int rotation_install(const char *id, int64_t expires, const char *certificate, const char *chain)
{
    return install(id, expires, certificate, chain);
}

void rotation_release(void *opaque)
{
    if (!opaque) return;
    mbedtls_platform_zeroize(opaque, sizeof(rotation_trial_t));
    free(opaque);
}

static void erase_rotation(nvs_handle_t handle, const char *id)
{
    rotation_key_t saved;
    size_t length = sizeof(saved);
    if (nvs_get_blob(handle, "rot_key_v1", &saved, &length) == ESP_OK
        && length == sizeof(saved) && memcmp(saved.id, id, sizeof(saved.id)) == 0) {
        nvs_erase_key(handle, "rot_key_v1");
    }
    mbedtls_platform_zeroize(&saved, sizeof(saved));
    nvs_erase_key(handle, "rot_trial_v1");
    nvs_commit(handle);
}

void *rotation_open(char id[37], int64_t *expires, uint8_t *attempts, bool *confirming)
{
    nvs_handle_t handle;
    if (open_storage(NVS_READWRITE, &handle) != ESP_OK) return NULL;
    size_t length = 0;
    rotation_trial_t *trial = NULL;
    if (nvs_get_blob(handle, "rot_trial_v1", NULL, &length) == ESP_OK && length == sizeof(*trial)) {
        trial = malloc(sizeof(*trial));
        if (trial && (nvs_get_blob(handle, "rot_trial_v1", trial, &length) != ESP_OK
            || length != sizeof(*trial) || trial->id[36] || !valid_bundle(&trial->bundle))) {
            rotation_release(trial);
            trial = NULL;
        }
    }
    if (trial && strcmp(trial->bundle.certificate, unit.client_cert) == 0) {
        // Recovery after the active record was committed but staging cleanup was interrupted.
        erase_rotation(handle, trial->id);
        rotation_release(trial);
        trial = NULL;
    }
    nvs_close(handle);
    if (trial) {
        memcpy(id, trial->id, sizeof(trial->id));
        *expires = trial->expires;
        *attempts = trial->attempts;
        *confirming = trial->confirming != 0;
    }
    return trial;
}

bool rotation_save_trial(void *opaque, uint8_t attempts, bool confirming)
{
    rotation_trial_t *trial = opaque;
    nvs_handle_t handle;
    if (open_storage(NVS_READWRITE, &handle) != ESP_OK) return false;
    const uint8_t old_attempts = trial->attempts, old_confirming = trial->confirming;
    trial->attempts = attempts;
    trial->confirming = confirming;
    bool ok = nvs_set_blob(handle, "rot_trial_v1", trial, sizeof(*trial)) == ESP_OK
        && nvs_commit(handle) == ESP_OK;
    if (!ok) {
        trial->attempts = old_attempts;
        trial->confirming = old_confirming;
    }
    nvs_close(handle);
    return ok;
}

bool rotation_promote(const void *opaque)
{
    const rotation_trial_t *trial = opaque;
    nvs_handle_t handle;
    if (!trial->confirming || open_storage(NVS_READWRITE, &handle) != ESP_OK) return false;
    const credential_t *bundle = &trial->bundle;
    const bool ok = nvs_set_blob(handle, "active_v1", bundle, sizeof(*bundle)) == ESP_OK
        && nvs_commit(handle) == ESP_OK;
    if (ok) {
        // WSS is borrowing the trial pair. Only this task reads or updates the active pair after boot.
        memcpy(unit.client_cert, bundle->certificate, sizeof(bundle->certificate));
        mbedtls_platform_zeroize(unit.client_key, sizeof(unit.client_key));
        memcpy(unit.client_key, bundle->key, sizeof(bundle->key));
        diagnostic_client_certificate_changed(unit.client_cert);
        erase_rotation(handle, trial->id);
    }
    nvs_close(handle);
    return ok;
}

void rotation_discard(const void *opaque)
{
    const rotation_trial_t *trial = opaque;
    nvs_handle_t handle;
    if (open_storage(NVS_READWRITE, &handle) == ESP_OK) {
        erase_rotation(handle, trial->id);
        nvs_close(handle);
    }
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

static int fleet_https(uint8_t uplink, const char *path, const char *port, esp_http_client_method_t method,
                       const void *candidate, bool mutual, const char *body, size_t length,
                       unsigned char *output, size_t capacity, size_t *received)
{
    char url[250];
    int size = snprintf(url, sizeof(url), "https://%s:%s%s", unit.relay_host, port, path);
    if (size <= 0 || (size_t)size >= sizeof(url)) return -1;
    response_t response = {.data = output, .capacity = capacity};
    const char *certificate = NULL, *key = NULL;
    if (mutual) enrollment_credentials(candidate, &certificate, &key);
    network_route_t route;
    if (!network_route_read(uplink, &route)) return -1;
    const esp_http_client_config_t config = {
        .if_name = &route.interface,
        .url = url,
        .cert_pem = unit.ca,
        .method = method,
        .client_cert_pem = certificate,
        .client_key_pem = key,
        .timeout_ms = 4000,
        .disable_auto_redirect = true,
        .max_authorization_retries = -1,
        .event_handler = collect_response,
        .user_data = &response,
    };
    esp_http_client_handle_t client = esp_http_client_init(&config);
    if (!client) return -1;
    int status = -1;
    const network_route_t *previous = network_dns_scope(&route);
    if ((!length || (esp_http_client_set_header(client, "Content-Type", "application/json") == ESP_OK
        && esp_http_client_set_post_field(client, body, (int)length) == ESP_OK))
        && esp_http_client_perform(client) == ESP_OK && !response.overflow) {
        status = esp_http_client_get_status_code(client);
        *received = response.length;
    }
    network_dns_scope(previous);
    esp_http_client_cleanup(client);
    return status;
}
int enrollment_https(uint8_t uplink, const char *body, size_t length,
                     unsigned char *output, size_t capacity, size_t *received)
{
    return fleet_https(uplink, "/device/v1/enroll", unit.enroll_port, HTTP_METHOD_POST, NULL, false,
                       body, length, output, capacity, received);
}

int rotation_https(uint8_t uplink, const char *id, const void *candidate, const char *body, size_t length,
                   unsigned char *output, size_t capacity, size_t *received)
{
    const char *path = "/device/v1/certificate/renew";
    char confirm[80];
    if (id) {
        int size = snprintf(confirm, sizeof(confirm), "%s/%s/confirm", path, id);
        if (size <= 0 || (size_t)size >= sizeof(confirm) || !candidate) return -1;
        path = confirm;
    }
    return fleet_https(uplink, path, unit.renew_port, id || body ? HTTP_METHOD_POST : HTTP_METHOD_GET,
                       candidate, true, body, length, output, capacity, received);
}
