#include "board.h"
#include "diagnostics.h"
#include "identity.h"
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_transport_ssl.h"
#include "esp_transport_ws.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "mbedtls/platform_util.h"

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

static bool open_relay(const char *host, uint16_t port, const char *path, const char *protocol,
                       unsigned wait_ms, const char *certificate, const char *key,
                       uint8_t uplink, relay_handles_t *out)
{
    struct ifreq interface;
    if (!board_uplink_interface(uplink, &interface)) return false;
    out->tls = esp_transport_ssl_init();
    if (!out->tls) return false;
    out->websocket = esp_transport_ws_init(out->tls);
    if (out->websocket) {
        esp_transport_ssl_set_cert_data(out->tls, unit.ca, strlen(unit.ca));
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

bool relay_connect(const char *host, uint16_t port, const char *path, const char *protocol,
                   unsigned wait_ms, const void *candidate, uint8_t uplink, relay_handles_t *out)
{
    const char *certificate, *key;
    enrollment_credentials(candidate, &certificate, &key);
    return open_relay(host, port, path, protocol, wait_ms, certificate, key, uplink, out);
}

typedef struct {
    char *host, *protocol, *certificate, *key;
    const char *path;
    unsigned wait_ms;
    uint16_t port;
} relay_probe_t;

// The WSS task starts one probe at a time. The worker publishes after closing its socket.
static atomic_int probe_state = -1;

static void free_probe(relay_probe_t *probe)
{
    if (probe->key) mbedtls_platform_zeroize(probe->key, strlen(probe->key));
    free(probe->key);
    free(probe->certificate);
    free(probe->protocol);
    free(probe->host);
    free(probe);
}

static void probe_ethernet(void *context)
{
    relay_probe_t *probe = context;
    relay_handles_t connection = {0};
    bool ready = open_relay(probe->host, probe->port, probe->path, probe->protocol,
        probe->wait_ms, probe->certificate, probe->key, BOARD_UPLINK_ETHERNET, &connection);
    if (ready) relay_close(&connection);
    free_probe(probe);
    atomic_store_explicit(&probe_state, ready ? 1 : -1, memory_order_release);
    vTaskDelete(NULL);
}

bool relay_probe_start(const char *host, uint16_t port, const char *static_path,
                       const char *protocol, unsigned wait_ms)
{
    // Reserve internal memory for the active session and the extra TLS handshake.
    if (atomic_load_explicit(&probe_state, memory_order_acquire) == 0 ||
        heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) < 64 * 1024) return false;
    relay_probe_t *probe = calloc(1, sizeof(*probe));
    if (!probe) return false;
    const char *certificate, *key;
    enrollment_credentials(NULL, &certificate, &key);
    // The active pair can rotate while the worker is using its snapshot.
    *probe = (relay_probe_t){.host = strdup(host), .protocol = strdup(protocol),
        .certificate = strdup(certificate), .key = strdup(key), .path = static_path,
        .wait_ms = wait_ms, .port = port};
    if (probe->host && probe->protocol && probe->certificate && probe->key) {
        atomic_store_explicit(&probe_state, 0, memory_order_release);
        if (xTaskCreate(probe_ethernet, "relay-probe", 8192, probe, 3, NULL) == pdPASS) return true;
        atomic_store_explicit(&probe_state, -1, memory_order_release);
    }
    free_probe(probe);
    return false;
}

int relay_probe_status(void)
{
    return atomic_load_explicit(&probe_state, memory_order_acquire);
}

void relay_spawn(TaskFunction_t task)
{
    ESP_ERROR_CHECK(xTaskCreate(task, "relay", 10240, NULL, 4, NULL) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM);
}

void relay_finish(void) { vTaskDelete(NULL); }
