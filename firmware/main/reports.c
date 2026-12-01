#include "esp_app_desc.h"
#include "esp_heap_caps.h"
#include "esp_ota_ops.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "identity.h"
#include "ports.h"
#include "settings.h"
#include "spool.h"
#include "mbedtls/x509_crt.h"
#include <string.h>

typedef struct {
    int32_t status;
    int32_t not_before[6], not_after[6];
} diagnostic_certificate_t;

static diagnostic_certificate_t certificates[2];
static portMUX_TYPE certificates_lock = portMUX_INITIALIZER_UNLOCKED;

static void copy_date(int32_t out[6], const mbedtls_x509_time *time)
{
    const int32_t values[] = {time->year, time->mon, time->day, time->hour, time->min, time->sec};
    memcpy(out, values, sizeof(values));
}

static void read_certificate(const char *pem, diagnostic_certificate_t *out)
{
    if (!pem[0]) return;
    mbedtls_x509_crt chain;
    mbedtls_x509_crt_init(&chain);
    out->status = mbedtls_x509_crt_parse(&chain, (const uint8_t *)pem, strlen(pem) + 1) == 0 ? 1 : -1;
    if (out->status == 1) {
        copy_date(out->not_before, &chain.valid_from);
        copy_date(out->not_after, &chain.valid_to);
    }
    mbedtls_x509_crt_free(&chain);
}

void diagnostic_certificates_init(void)
{
    read_certificate(unit.local_cert, &certificates[0]);
    read_certificate(unit.client_cert, &certificates[1]);
}

void diagnostic_client_certificate_changed(const char *pem)
{
    diagnostic_certificate_t updated = {0};
    read_certificate(pem, &updated);
    portENTER_CRITICAL(&certificates_lock);
    certificates[1] = updated;
    portEXIT_CRITICAL(&certificates_lock);
}

void diagnostic_certificates(diagnostic_certificate_t out[2])
{
    portENTER_CRITICAL(&certificates_lock);
    memcpy(out, certificates, sizeof(certificates));
    portEXIT_CRITICAL(&certificates_lock);
}

typedef struct {
    port_stats_t counters;
    bool enabled;
    bool busy;
} port_snapshot_t;

typedef struct {
    const char *id, *serial, *boot, *version, *slot;
    port_snapshot_t ports[2];
    uint32_t revision, dropped, internal_free, internal_minimum, psram_free, task_count;
    uint8_t build[8];
    bool time_trusted, ethernet_up;
} device_snapshot_t;

void device_snapshot(device_snapshot_t *out)
{
    const esp_partition_t *slot = esp_ota_get_running_partition();
    const esp_app_desc_t *app = esp_app_get_description();
    const board_settings_t config = settings_current();
    *out = (device_snapshot_t){
        .id = unit.id, .serial = unit.serial, .boot = boot_id, .version = app->version,
        .slot = slot ? slot->label : "unknown",
        .revision = config.revision,
        .dropped = spool_dropped(),
        .internal_free = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
        .internal_minimum = heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
        .psram_free = heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
        .task_count = uxTaskGetNumberOfTasks(),
        .time_trusted = trusted_time(),
        .ethernet_up = ethernet && esp_netif_is_netif_up(ethernet),
    };
    memcpy(out->build, app->app_elf_sha256, sizeof(out->build));
    for (int i = 0; i < 2; ++i) {
        out->ports[i] = (port_snapshot_t){
            .counters = port_stats(i + 1),
            .enabled = config.uart[i].enabled != 0,
            .busy = port_busy(i + 1),
        };
    }
}
