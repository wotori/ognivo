#include "ports.h"
#include "gateway_config.h"
#include "gateway_session.h"
#include "driver/uart.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include <unistd.h>

static SemaphoreHandle_t locks[3];
static port_stats_t stats[3];
static portMUX_TYPE stats_lock = portMUX_INITIALIZER_UNLOCKED;
#define COUNT(p, field, n) do { portENTER_CRITICAL(&stats_lock); stats[p].field += (n); portEXIT_CRITICAL(&stats_lock); } while (0)

port_stats_t port_stats(int port)
{
    portENTER_CRITICAL(&stats_lock);
    port_stats_t copy = stats[port];
    portEXIT_CRITICAL(&stats_lock);
    return copy;
}

int port_claim(int port, unsigned ms) { return xSemaphoreTake(locks[port], pdMS_TO_TICKS(ms)) == pdTRUE; }
void port_release(int port) { xSemaphoreGive(locks[port]); }
void port_discard_input(int port) { uart_flush_input(port); }

int port_read(int port, void *buf, size_t cap, unsigned ms)
{
    int n = uart_read_bytes(port, buf, cap, pdMS_TO_TICKS(ms));
    if (n > 0) COUNT(port, rx, n);
    if (n < 0) COUNT(port, errors, 1);
    return n;
}

int port_write(int port, const void *data, size_t len)
{
    int n = uart_write_bytes(port, data, len);
    if (n > 0) COUNT(port, tx, n);
    if (n != (int)len || uart_wait_tx_done(port, pdMS_TO_TICKS(5000)) != ESP_OK) {
        COUNT(port, errors, 1);
        return -1;
    }
    return n;
}

void port_delay_ms(unsigned ms) { vTaskDelay(pdMS_TO_TICKS(ms)); }

void port_frame_error(int port, bool timeout)
{
    if (timeout) COUNT(port, timeouts, 1);
    else COUNT(port, errors, 1);
}

void board_sample(int status, int16_t t, uint16_t rh)
{
    if (status == 0) ESP_LOGI("sht30", "temperature_x10=%d humidity_x10=%u", (int)t, (unsigned)rh);
    else ESP_LOGD("sht30", "no valid sample");
}

static void poll_sensor(void *arg)
{
    (void)arg;
    for (;;) {
        if (port_claim(2, 10)) {
            ognivo_sample();
            port_release(2);
        }
        vTaskDelay(pdMS_TO_TICKS(10000));
    }
}

static void network_task(void *arg)
{
    int port = (int)(intptr_t)arg;
    const gateway_port_config_t *config = &gateway_config_active()->ports[port - 1];
    for (;;) {
        if (config->mode == GATEWAY_RAW_CLIENT) {
            int fd = gateway_connect_client(config);
            if (fd >= 0) {
                gateway_serve(fd, port, config);
                close(fd);
            }
        } else {
            int listener = gateway_listen(config);
            if (listener >= 0) {
                while (gateway_accept_session(listener, port, config)) { }
                close(listener);
            }
        }
        vTaskDelay(pdMS_TO_TICKS(2000));
    }
}

void ports_start(void)
{
    const gateway_config_t *config = gateway_config_active();
    for (int port = 1; port <= 2; port++) {
        locks[port] = xSemaphoreCreateMutex();
        ESP_ERROR_CHECK(locks[port] ? ESP_OK : ESP_ERR_NO_MEM);
        if (config->ports[port - 1].mode != GATEWAY_DISABLED) {
            ESP_ERROR_CHECK(xTaskCreate(network_task, port == 1 ? "serial232" : "serial485",
                                        5120, (void *)(intptr_t)port, 4, NULL) == pdPASS
                            ? ESP_OK : ESP_ERR_NO_MEM);
        }
    }
    if (config->poll_sht30 && config->ports[1].mode == GATEWAY_MODBUS_SERVER &&
        config->ports[1].modbus_unit == 1) {
        ESP_ERROR_CHECK(xTaskCreate(poll_sensor, "poll485", 4096, NULL, 4, NULL) == pdPASS
                        ? ESP_OK : ESP_ERR_NO_MEM);
    }
}
