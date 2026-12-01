#include "board.h"
#include "diagnostics.h"
#include "identity.h"
#include <string.h>
#include <time.h>
#include "esp_log.h"
#include "esp_transport_ssl.h"
#include "esp_transport_ws.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"

typedef struct {
    esp_transport_handle_t tls, websocket;
} relay_handles_t;

extern void enrollment_credentials(const void *candidate, const char **certificate, const char **key);

bool relay_ethernet_ready(void)
{
    esp_netif_ip_info_t ip;
    return ethernet && esp_netif_is_netif_up(ethernet)
        && esp_netif_get_ip_info(ethernet, &ip) == ESP_OK && ip.ip.addr != 0;
}

int64_t relay_utc(void) { return time(NULL); }

bool relay_send_text(esp_transport_handle_t ws, const uint8_t *bytes, size_t size, unsigned wait_ms)
{
    return esp_transport_ws_send_raw(ws, WS_TRANSPORT_OPCODES_FIN | WS_TRANSPORT_OPCODES_TEXT,
        (const char *)bytes, size, wait_ms) == (int)size;
}

void relay_link_changed(bool online)
{
    diag_event(online ? DIAG_RELAY_UP : DIAG_RELAY_DOWN, online);
    if (online) ESP_LOGI("relay", "authenticated session established");
}

void relay_close(relay_handles_t *connection)
{
    if (connection->websocket) {
        esp_transport_close(connection->websocket);
        esp_transport_destroy(connection->websocket);
    }
    if (connection->tls) esp_transport_destroy(connection->tls);
    *connection = (relay_handles_t){0};
}

bool relay_connect(const char *host, uint16_t port, const char *path, const char *protocol,
                   unsigned wait_ms, const void *candidate, uint8_t uplink, relay_handles_t *out)
{
    struct ifreq interface;
    if (!board_uplink_interface(uplink, &interface)) return false;
    out->tls = esp_transport_ssl_init();
    if (!out->tls) return false;
    out->websocket = esp_transport_ws_init(out->tls);
    if (out->websocket) {
        esp_transport_ssl_set_cert_data(out->tls, unit.ca, strlen(unit.ca));
        const char *certificate, *key;
        enrollment_credentials(candidate, &certificate, &key);
        esp_transport_ssl_set_client_cert_data(out->tls, certificate, strlen(certificate));
        esp_transport_ssl_set_client_key_data(out->tls, key, strlen(key));
        esp_transport_ws_set_path(out->websocket, path);
        esp_transport_ssl_set_interface_name(out->tls, &interface);
        bool connected = esp_transport_ws_set_subprotocol(out->websocket, protocol) == ESP_OK &&
            esp_transport_connect(out->websocket, host, port, wait_ms) == 0;
        // ESP-TLS borrows the name. The synchronous connect has applied it to the socket.
        esp_transport_ssl_set_interface_name(out->tls, NULL);
        if (connected) return true;
    }
    relay_close(out);
    return false;
}

void relay_spawn(TaskFunction_t task)
{
    ESP_ERROR_CHECK(xTaskCreate(task, "relay", 10240, NULL, 4, NULL) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM);
}

void relay_finish(void) { vTaskDelete(NULL); }
