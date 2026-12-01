#include "board.h"
#include "network_dns.h"
#include "identity.h"
#include "manifest.h"
#include "settings.h"
#include "driver/uart.h"
#include "esp_app_desc.h"
#include "esp_http_client.h"
#include "lwip/sockets.h"
#include "esp_ota_ops.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mbedtls/sha256.h"
#include "nvs.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
    const esp_partition_t *handle;
    uint32_t address, size;
    const char *label;
} ota_slot_t;

typedef struct {
    uint32_t epoch;
    char model[32], version[32];
} ota_image_t;

extern void ognivo_ota_download_task(void *);

static SemaphoreHandle_t writers;
static portMUX_TYPE report_lock = portMUX_INITIALIZER_UNLOCKED;
static const char *release_pem = "";
static char next_release_pem[sizeof(unit.release_pub)];

bool ota_initialize_lock(void)
{
    // Identity is already loaded and the factory partition is only read here.
    if (p256_public_key_distinct(unit.release_pub, unit.time_pub)) {
        release_pem = unit.release_pub;
        nvs_handle_t h;
        if (nvs_open_from_partition("factory", "board", NVS_READONLY, &h) == ESP_OK) {
            size_t length = sizeof(next_release_pem);
            const esp_err_t result = nvs_get_str(h, "release_next", next_release_pem, &length);
            nvs_close(h);
            if (result != ESP_OK || !p256_public_key_distinct(next_release_pem, unit.time_pub)
                || !p256_public_key_distinct(next_release_pem, release_pem)) {
                next_release_pem[0] = '\0';
            }
        }
    }
    writers = xSemaphoreCreateMutex();
    return writers != NULL;
}

bool ota_lock(unsigned wait_ms)
{
    return writers && xSemaphoreTake(writers, pdMS_TO_TICKS(wait_ms)) == pdTRUE;
}

void ota_unlock(void) { xSemaphoreGive(writers); }
void ota_report_lock(void) { portENTER_CRITICAL(&report_lock); }
void ota_report_unlock(void) { portEXIT_CRITICAL(&report_lock); }
const char *ota_release_pem(void) { return release_pem; }
const char *ota_next_release_pem(void) { return next_release_pem; }

bool ota_record_read(void *data, size_t size)
{
    nvs_handle_t h;
    if (nvs_open_from_partition("runtime", "ota", NVS_READONLY, &h) != ESP_OK) return false;
    size_t actual = size;
    const esp_err_t err = nvs_get_blob(h, "record", data, &actual);
    nvs_close(h);
    return err == ESP_OK && actual == size;
}

bool ota_record_write(const void *data, size_t size)
{
    nvs_handle_t h;
    if (nvs_open_from_partition("runtime", "ota", NVS_READWRITE, &h) != ESP_OK) return false;
    const bool ok = nvs_set_blob(h, "record", data, size) == ESP_OK && nvs_commit(h) == ESP_OK;
    nvs_close(h);
    return ok;
}

bool ota_slot(bool running, ota_slot_t *out)
{
    const esp_partition_t *partition = running ? esp_ota_get_running_partition() : esp_ota_get_next_update_partition(NULL);
    if (!partition) return false;
    *out = (ota_slot_t){partition, partition->address, partition->size, partition->label};
    return true;
}

bool ota_image(const esp_partition_t *partition, ota_image_t *out)
{
    esp_app_desc_t description;
    if (partition) {
        if (esp_ota_get_partition_description(partition, &description) != ESP_OK) return false;
    } else {
        description = *esp_app_get_description();
    }
    out->epoch = description.secure_version;
    memcpy(out->model, description.project_name, sizeof(out->model));
    memcpy(out->version, description.version, sizeof(out->version));
    return true;
}

bool ota_trial_pending(void)
{
    esp_ota_img_states_t state;
    const esp_partition_t *running = esp_ota_get_running_partition();
    return running && esp_ota_get_state_partition(running, &state) == ESP_OK && state == ESP_OTA_IMG_PENDING_VERIFY;
}

bool ota_services_ready(void)
{
    return settings_ready() && uart_is_driver_installed(1) && uart_is_driver_installed(2) && ethernet;
}

mbedtls_sha256_context *ota_digest_new(void)
{
    mbedtls_sha256_context *context = malloc(sizeof(*context));
    if (!context) return NULL;
    mbedtls_sha256_init(context);
    if (mbedtls_sha256_starts(context, 0) == 0) return context;
    mbedtls_sha256_free(context);
    free(context);
    return NULL;
}

void ota_digest_drop(mbedtls_sha256_context *context)
{
    mbedtls_sha256_free(context);
    free(context);
}

esp_http_client_handle_t ota_http_open(uint8_t uplink, const char *url, const char *auth, int64_t *length)
{
    network_route_t route;
    if (!network_route_read(uplink, &route)) return NULL;
    const esp_http_client_config_t config = {
        .if_name = &route.interface,
        .url = url, .cert_pem = unit.ca, .timeout_ms = 5000,
        .disable_auto_redirect = true, .transport_type = HTTP_TRANSPORT_OVER_SSL,
    };
    esp_http_client_handle_t client = esp_http_client_init(&config);
    if (!client) return NULL;
    const network_route_t *previous = network_dns_scope(&route);
    bool opened = esp_http_client_set_header(client, "Authorization", auth) == ESP_OK
        && esp_http_client_open(client, 0) == ESP_OK;
    network_dns_scope(previous);
    if (opened) {
        *length = esp_http_client_fetch_headers(client);
        if (esp_http_client_get_status_code(client) == 200 && *length >= 0 && network_route_current(&route)) return client;
        esp_http_client_close(client);
    }
    esp_http_client_cleanup(client);
    return NULL;
}

static void reboot_task(void *ctx)
{
    vTaskDelay(pdMS_TO_TICKS(800));
    esp_restart();
}

void ota_schedule_restart(void)
{
    if (xTaskCreate(reboot_task, "ota-reboot", 2048, NULL, 4, NULL) != pdPASS) esp_restart();
}

bool ota_spawn_download(void *download)
{
    return xTaskCreate(ognivo_ota_download_task, "ota-download", 10240, download, 4, NULL) == pdPASS;
}

void ota_finish_task(void) { vTaskDelete(NULL); }
