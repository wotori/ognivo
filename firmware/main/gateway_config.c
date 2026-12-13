#include "config_json.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include "driver/usb_serial_jtag.h"
#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"

#define NVS_NAMESPACE "ognivo_usb"
#define CONFIG_KEY "settings_v1"
#define PREFIX "OGNIVO1 "
#define ID_LENGTH 8

static gateway_config_t running, saved;
static bool stored_invalid;
static char line[GATEWAY_JSON_SIZE + 64], json[GATEWAY_JSON_SIZE];

const gateway_config_t *gateway_config_active(void)
{
    return &running;
}

void gateway_config_load(void)
{
    config_defaults(&running);
    nvs_handle_t nvs;
    esp_err_t rc = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
    if (rc == ESP_OK) {
        size_t length = sizeof(json);
        rc = nvs_get_str(nvs, CONFIG_KEY, json, &length);
        nvs_close(nvs);
        if (rc == ESP_OK && config_parse(json, &running))
            rc = ESP_ERR_INVALID_STATE;
    }
    stored_invalid = rc != ESP_OK && rc != ESP_ERR_NVS_NOT_FOUND;
    if (stored_invalid) ESP_LOGW("setup", "Invalid saved settings; transports disabled until reconfigured over USB");
    saved = running;
}

static esp_err_t persist(const gateway_config_t *config)
{
    if (!config_format(config, json, sizeof(json))) return ESP_ERR_INVALID_SIZE;
    nvs_handle_t nvs;
    esp_err_t rc = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
    if (rc != ESP_OK) return rc;
    rc = nvs_set_str(nvs, CONFIG_KEY, json);
    if (rc == ESP_OK) rc = nvs_commit(nvs);
    nvs_close(nvs);
    return rc;
}

static bool usb_write(const char *text)
{
    size_t length = strlen(text);
    while (length) {
        int n = usb_serial_jtag_write_bytes(text, length, pdMS_TO_TICKS(750));
        if (n <= 0) return false;
        text += n;
        length -= (size_t)n;
    }
    return true;
}

static void reply(const char *id, bool ok, const char *message)
{
    char header[40];
    snprintf(header, sizeof(header), "\n" PREFIX "%s %s ", id, ok ? "OK" : "ERR");
    if (usb_write(header) && usb_write(message)) usb_write("\n");
}

static void info(const char *id)
{
    uint8_t mac[6];
    if (esp_efuse_mac_get_default(mac) != ESP_OK) {
        reply(id, false, "cannot read board identity");
        return;
    }
    esp_netif_ip_info_t ip = {0};
    esp_netif_t *eth = esp_netif_get_handle_from_ifkey("ETH_DEF");
    if (eth && esp_netif_is_netif_up(eth)) esp_netif_get_ip_info(eth, &ip);
    snprintf(json, sizeof(json),
        "{\"model\":\"Ognivo Pulse G1\",\"version\":\"%s\","
        "\"serial\":\"%02X%02X%02X%02X%02X%02X\",\"ipv4\":\"" IPSTR "\","
        "\"saved_valid\":%s}",
        esp_app_get_description()->version,
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
        IP2STR(&ip.ip), stored_invalid ? "false" : "true");
    reply(id, true, json);
}

static void command(void)
{
    if (strncmp(line, PREFIX, sizeof(PREFIX) - 1)) return;
    char *id = line + sizeof(PREFIX) - 1;
    if (strlen(id) < ID_LENGTH + 2 || id[ID_LENGTH] != ' ') return;
    for (size_t i = 0; i < ID_LENGTH; i++)
        if (!isxdigit((unsigned char)id[i])) return;
    id[ID_LENGTH] = '\0';
    char *verb = id + ID_LENGTH + 1;
    if (!strcmp(verb, "INFO")) {
        info(id);
    } else if (!strcmp(verb, "GET") || !strcmp(verb, "SAVED")) {
        bool ok = config_format(!strcmp(verb, "GET") ? &running : &saved, json, sizeof(json));
        reply(id, ok, ok ? json : "cannot format settings");
    } else if (!strncmp(verb, "PUT ", 4)) {
        gateway_config_t next;
        const char *error = config_parse(verb + 4, &next);
        if (!error && persist(&next) != ESP_OK) error = "cannot save settings to NVS";
        if (!error) {
            saved = next;
            stored_invalid = false;
        }
        reply(id, !error, error ? error : "saved");
    } else if (!strcmp(verb, "REBOOT")) {
        reply(id, true, "rebooting");
        usb_serial_jtag_wait_tx_done(pdMS_TO_TICKS(500));
        vTaskDelay(pdMS_TO_TICKS(150));
        esp_restart();
    } else {
        reply(id, false, "unknown command");
    }
}

static void usb_task(void *unused)
{
    (void)unused;
    uint8_t chunk[128];
    size_t length = 0;
    bool discard = false;
    for (;;) {
        int count = usb_serial_jtag_read_bytes(chunk, sizeof(chunk), portMAX_DELAY);
        for (int i = 0; i < count; i++) {
            uint8_t c = chunk[i];
            if (c == '\n') {
                if (!discard) {
                    if (length && line[length - 1] == '\r') length--;
                    line[length] = '\0';
                    command();
                }
                length = 0;
                discard = false;
            } else if (c == 0 || length == sizeof(line) - 1) {
                discard = true;
            } else if (!discard) {
                line[length++] = (char)c;
            }
        }
    }
}

void gateway_config_console_start(void)
{
    usb_serial_jtag_driver_config_t cfg = {
        .rx_buffer_size = 4096, .tx_buffer_size = 4096,
    };
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&cfg));
    ESP_ERROR_CHECK(xTaskCreate(usb_task, "usb_setup", 8192, NULL, 3, NULL) == pdPASS ?
                    ESP_OK : ESP_ERR_NO_MEM);
}
