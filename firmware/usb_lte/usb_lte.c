#include "board.h"
#include "esp_log.h"
#include "iot_usbh_cdc.h"
#include "iot_usbh_modem.h"
#include "nvs.h"

static const char *const tag = "usb_lte";

// Vendor-tested USB compositions from the ESP-IoT-Solution PPP example.
static const usb_modem_id_t supported_modems[] = {
    {
        .match_id = {.match_flags = USB_DEVICE_ID_MATCH_VID_PID, .idVendor = 0x1E0E, .idProduct = 0x9011},
        .modem_itf_num = 5,
        .at_itf_num = -1,
        .name = "SIMCom A7670E",
    },
    {
        .match_id = {.match_flags = USB_DEVICE_ID_MATCH_VID_PID, .idVendor = 0x2C7C, .idProduct = 0x0125},
        .modem_itf_num = 2,
        .at_itf_num = -1,
        .name = "Quectel EC20",
    },
    {.match_id = {0}},
};

static esp_err_t read_apn(char *apn, size_t capacity)
{
    nvs_handle_t factory;
    esp_err_t result = nvs_open_from_partition("factory", "board", NVS_READONLY, &factory);
    if (result != ESP_OK) return result;
    size_t length = capacity;
    result = nvs_get_str(factory, "lte_apn", apn, &length);
    nvs_close(factory);
    if (result == ESP_ERR_NVS_NOT_FOUND) return ESP_OK;
    if (result != ESP_OK) return result;

    // The modem library uses the APN in an AT command.
    for (const char *c = apn; *c; ++c) {
        if ((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') ||
            (*c >= '0' && *c <= '9') || *c == '.' || *c == '-') continue;
        return ESP_ERR_INVALID_ARG;
    }
    return ESP_OK;
}

// Called once after commissioning data and the ESP-IDF event loop are initialized.
void board_start_usb_lte(void)
{
    char apn[101] = {0};
    esp_err_t result = read_apn(apn, sizeof(apn));
    if (result != ESP_OK) {
        ESP_LOGW(tag, "Factory LTE configuration unavailable: %s", esp_err_to_name(result));
        return;
    }
    const usbh_cdc_driver_config_t cdc = {
        .task_stack_size = 4096,
        .task_priority = 6,
        .task_coreid = 0,
    };
    result = usbh_cdc_driver_install(&cdc);
    if (result != ESP_OK) {
        ESP_LOGW(tag, "USB host setup failed: %s", esp_err_to_name(result));
        return;
    }
    const usbh_modem_config_t modem = {
        .modem_id_list = supported_modems,
        .at_tx_buffer_size = 256,
        .at_rx_buffer_size = 256,
        .pdp = {.enable = apn[0] != '\0', .cid = 1, .type = "IP", .apn = apn},
    };
    result = usbh_modem_install(&modem);
    if (result != ESP_OK) {
        ESP_LOGW(tag, "USB modem setup failed: %s", esp_err_to_name(result));
        usbh_cdc_driver_uninstall();
        return;
    }
    if (!board_attach_cellular(usbh_modem_get_netif())) {
        ESP_LOGW(tag, "Could not register the USB modem PPP interface");
        if (usbh_modem_uninstall() == ESP_OK) usbh_cdc_driver_uninstall();
    }
}
