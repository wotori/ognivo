#include "settings.h"
#include "identity.h"
#include <stdlib.h>
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "nvs.h"

extern void settings_watch_tick(void);
extern void settings_snapshot(board_settings_t *out);

static SemaphoreHandle_t actions;
static char vpn_relay_ips[9 * 16];
static bool vpn_provisioned;
static portMUX_TYPE snapshot = portMUX_INITIALIZER_UNLOCKED;

static void watch(void *arg)
{
    for (;;) {
        settings_watch_tick();
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

bool settings_storage_init(void)
{
    if (nvs_flash_init_partition("runtime") != ESP_OK) return false;
    nvs_handle_t h;
    if (nvs_open_from_partition("factory", "board", NVS_READONLY, &h) != ESP_OK) return false;
    size_t len = sizeof(vpn_relay_ips);
    esp_err_t result = nvs_get_str(h, "vpn_relay_ips", vpn_relay_ips, &len);
    nvs_close(h);
    if (result != ESP_OK && result != ESP_ERR_NVS_NOT_FOUND) return false;
    vpn_provisioned = result == ESP_OK;
    actions = xSemaphoreCreateMutex();
    return actions != NULL;
}

bool settings_spawn_watch(void)
{
    return xTaskCreate(watch, "cfg-watch", 8192, NULL, 4, NULL) == pdPASS;
}

bool settings_lock(uint32_t wait_ms)
{
    return actions && xSemaphoreTake(actions, pdMS_TO_TICKS(wait_ms)) == pdTRUE;
}

void settings_unlock(void) { xSemaphoreGive(actions); }
void settings_snapshot_lock(void) { portENTER_CRITICAL(&snapshot); }
void settings_snapshot_unlock(void) { portEXIT_CRITICAL(&snapshot); }
void settings_rollback_failed(void) { ESP_LOGE("config", "rollback storage failure"); }

const char *settings_vpn_relay_ips(void) { return vpn_provisioned ? vpn_relay_ips : NULL; }
const char *settings_default_host(void) { return unit.relay_host; }
uint16_t settings_default_port(void) { return (uint16_t)atoi(unit.relay_port); }

int settings_read(uint8_t *buf, size_t cap)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open_from_partition("runtime", "settings", NVS_READONLY, &h);
    if (err == ESP_ERR_NVS_NOT_FOUND) return 0;
    if (err != ESP_OK) return -1;
    size_t size = cap;
    err = nvs_get_blob(h, "snapshot", buf, &size);
    nvs_close(h);
    if (err == ESP_ERR_NVS_NOT_FOUND) return 0;
    return err == ESP_OK && size != 0 ? (int)size : -1;
}

int settings_store(const uint8_t *buf, size_t len)
{
    nvs_handle_t h;
    if (nvs_open_from_partition("runtime", "settings", NVS_READWRITE, &h) != ESP_OK) return -1;
    const bool ok = nvs_set_blob(h, "snapshot", buf, len) == ESP_OK && nvs_commit(h) == ESP_OK;
    nvs_close(h);
    return ok ? 0 : -1;
}

// Per-key atomic NVS blobs. Keep the previous slot while writing its replacement.
int diagnostics_read(uint8_t slot, uint8_t *buf, size_t capacity)
{
    nvs_handle_t h;
    esp_err_t result = nvs_open_from_partition("runtime", "diagnostics", NVS_READONLY, &h);
    if (result == ESP_ERR_NVS_NOT_FOUND) return 0;
    if (result != ESP_OK) return -1;
    size_t size = capacity;
    result = nvs_get_blob(h, slot ? "log_b" : "log_a", buf, &size);
    nvs_close(h);
    if (result == ESP_ERR_NVS_NOT_FOUND) return 0;
    if (result == ESP_ERR_NVS_TYPE_MISMATCH) return -2;
    if (result == ESP_ERR_NVS_INVALID_LENGTH) return -3;
    return result == ESP_OK ? (int)size : -1;
}

bool diagnostics_write(uint8_t slot, const uint8_t *buf, size_t size)
{
    nvs_handle_t h;
    if (nvs_open_from_partition("runtime", "diagnostics", NVS_READWRITE, &h) != ESP_OK) return false;
    const bool stored = nvs_set_blob(h, slot ? "log_b" : "log_a", buf, size) == ESP_OK
        && nvs_commit(h) == ESP_OK;
    nvs_close(h);
    return stored;
}

board_settings_t settings_current(void)
{
    board_settings_t result;
    settings_snapshot(&result);
    return result;
}

bool settings_net_dhcp(bool enabled)
{
    esp_netif_dhcp_status_t status;
    if (esp_netif_dhcpc_get_status(ethernet, &status) != ESP_OK) return false;
    if (enabled) {
        return status == ESP_NETIF_DHCP_STARTED || esp_netif_dhcpc_start(ethernet) == ESP_OK;
    }
    return status == ESP_NETIF_DHCP_STOPPED || esp_netif_dhcpc_stop(ethernet) == ESP_OK;
}

bool settings_net_address(uint32_t address, uint32_t mask, uint32_t gateway)
{
    const esp_netif_ip_info_t info = {.ip.addr = address, .netmask.addr = mask, .gw.addr = gateway};
    return esp_netif_set_ip_info(ethernet, &info) == ESP_OK;
}

bool settings_net_dns(bool backup, uint32_t address)
{
    const esp_netif_dns_info_t dns = {.ip.type = ESP_IPADDR_TYPE_V4, .ip.u_addr.ip4.addr = address};
    return esp_netif_set_dns_info(ethernet, backup ? ESP_NETIF_DNS_BACKUP : ESP_NETIF_DNS_MAIN, &dns) == ESP_OK;
}
