#include "board.h"
#include "identity.h"
#include <string.h>
#include <time.h>
#include "esp_https_server.h"
#include "mbedtls/pkcs5.h"
#include "nvs.h"

extern esp_err_t ognivo_web_route(httpd_req_t *request, const char *uri, size_t length, unsigned method);

size_t web_header(httpd_req_t *request, const char *name, char *value, size_t capacity)
{
    size_t n = httpd_req_get_hdr_value_len(request, name);
    if (n == 0 || n >= capacity || httpd_req_get_hdr_value_str(request, name, value, capacity) != ESP_OK) return 0;
    return n;
}

esp_err_t web_send(httpd_req_t *request, const char *status, const char *mime, const void *body, size_t size)
{
    httpd_resp_set_status(request, status);
    httpd_resp_set_type(request, mime);
    httpd_resp_set_hdr(request, "Cache-Control", "no-store");
    httpd_resp_set_hdr(request, "X-Content-Type-Options", "nosniff");
    httpd_resp_set_hdr(request, "Referrer-Policy", "no-referrer");
    return httpd_resp_send(request, body, size);
}

const char *web_host(void) { return unit.host; }

const char *web_asset(unsigned asset, size_t *size)
{
    extern const char page[] asm("_binary_index_html_start"), page_end[] asm("_binary_index_html_end");
    extern const char script[] asm("_binary_app_js_start"), script_end[] asm("_binary_app_js_end");
    extern const char style[] asm("_binary_style_css_start"), style_end[] asm("_binary_style_css_end");
    switch (asset) {
        case 0: *size = page_end - page - 1; return page;
        case 1: *size = script_end - script - 1; return script;
        case 2: *size = style_end - style - 1; return style;
        default: *size = 0; return NULL;
    }
}

bool web_expiration(uint32_t remaining, char *out, size_t capacity)
{
    time_t expires = time(NULL) + remaining;
    struct tm utc;
    return gmtime_r(&expires, &utc) != NULL && strftime(out, capacity, "%Y-%m-%dT%H:%M:%SZ", &utc) != 0;
}

typedef struct { char salt[33], hash[65]; } password_t;
_Static_assert(sizeof(password_t) == 98, "password storage ABI");

enum { PASSWORD_ERROR, PASSWORD_MISSING, PASSWORD_FOUND };

int web_load_admin(password_t *out)
{
    nvs_handle_t h;
    esp_err_t error = nvs_open_from_partition("runtime", "users", NVS_READONLY, &h);
    if (error == ESP_OK) {
        size_t n = sizeof(*out);
        error = nvs_get_blob(h, "admin", out, &n);
        nvs_close(h);
        if (error == ESP_OK) return n == sizeof(*out) ? PASSWORD_FOUND : PASSWORD_ERROR;
    }
    return error == ESP_ERR_NVS_NOT_FOUND ? PASSWORD_MISSING : PASSWORD_ERROR;
}

bool web_factory_password(bool viewer, password_t *out)
{
    if (viewer) return false;
    memcpy(out->salt, unit.admin_salt, sizeof(out->salt));
    memcpy(out->hash, unit.admin_hash, sizeof(out->hash));
    return true;
}

bool web_store_admin(const password_t *value)
{
    nvs_handle_t h;
    if (nvs_open_from_partition("runtime", "users", NVS_READWRITE, &h) != ESP_OK) return false;
    bool ok = nvs_set_blob(h, "admin", value, sizeof(*value)) == ESP_OK && nvs_commit(h) == ESP_OK;
    nvs_close(h);
    return ok;
}

bool web_pbkdf2(const uint8_t *password, size_t length, const uint8_t *salt, size_t salt_length,
                unsigned rounds, uint8_t *output, size_t output_length)
{
    return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, password, length, salt, salt_length,
                                        rounds, output_length, output) == 0;
}

static esp_err_t route(httpd_req_t *request)
{
    if (!board_management_socket_allowed(httpd_req_to_sockfd(request))) return ESP_FAIL;
    unsigned method;
    switch (request->method) {
        case HTTP_GET: method = 0; break;
        case HTTP_POST: method = 1; break;
        case HTTP_PUT: method = 2; break;
        case HTTP_DELETE: method = 3; break;
        default: return ESP_FAIL;
    }
    return ognivo_web_route(request, request->uri, request->content_len, method);
}

void management_start(void)
{
    httpd_ssl_config_t config = HTTPD_SSL_CONFIG_DEFAULT();
    config.httpd.uri_match_fn = httpd_uri_match_wildcard;
    config.httpd.stack_size = 12288;
    config.httpd.max_open_sockets = 3;
    config.httpd.lru_purge_enable = true;
    config.servercert = (const uint8_t *)unit.local_cert;
    config.servercert_len = strlen(unit.local_cert) + 1;
    config.prvtkey_pem = (const uint8_t *)unit.local_key;
    config.prvtkey_len = strlen(unit.local_key) + 1;
    httpd_handle_t server;
    ESP_ERROR_CHECK(httpd_ssl_start(&server, &config));
    const httpd_method_t methods[] = {HTTP_GET, HTTP_POST, HTTP_PUT, HTTP_DELETE};
    for (size_t i = 0; i < sizeof(methods) / sizeof(*methods); ++i) {
        const httpd_uri_t uri = {.uri = "/*", .method = methods[i], .handler = route};
        ESP_ERROR_CHECK(httpd_register_uri_handler(server, &uri));
    }
}
