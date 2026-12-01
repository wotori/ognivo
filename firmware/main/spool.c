#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs_flash.h"

static QueueHandle_t incoming;
static SemaphoreHandle_t mutex;
static nvs_handle_t handle;

static void key_for(unsigned slot, char key[8]) { snprintf(key, 8, "r%03u", slot); }

bool spool_open(unsigned capacity, size_t sample_size)
{
    if (nvs_flash_init_partition("spool") != ESP_OK ||
        nvs_open_from_partition("spool", "sensor", NVS_READWRITE, &handle) != ESP_OK)
        return false;

    mutex = xSemaphoreCreateMutex();
    incoming = xQueueCreate(capacity, sample_size);
    ESP_ERROR_CHECK(mutex && incoming ? ESP_OK : ESP_ERR_NO_MEM);
    return true;
}

void spool_spawn(TaskFunction_t writer, bool use_card)
{
    ESP_ERROR_CHECK(xTaskCreate(writer, "telemetry", 8192, (void *)(uintptr_t)use_card, 3, NULL) == pdPASS
        ? ESP_OK : ESP_ERR_NO_MEM);
}

bool spool_push_sample(const uint8_t *sample)
{
    return incoming && xQueueSend(incoming, sample, 0) == pdTRUE;
}

bool spool_wait_sample(uint8_t *sample, uint32_t wait_ms)
{
    return xQueueReceive(incoming, sample, pdMS_TO_TICKS(wait_ms)) == pdTRUE;
}

bool spool_lock(uint32_t ms)
{
    const TickType_t ticks = ms == UINT32_MAX ? portMAX_DELAY : pdMS_TO_TICKS(ms);
    return mutex && xSemaphoreTake(mutex, ticks) == pdTRUE;
}

void spool_unlock(void) { xSemaphoreGive(mutex); }

int spool_read_slot(unsigned slot, uint8_t *record, size_t capacity)
{
    char key[8];
    key_for(slot, key);
    size_t size = capacity;
    const esp_err_t status = nvs_get_blob(handle, key, record, &size);
    if (status == ESP_ERR_NVS_NOT_FOUND) return 0;
    if (status == ESP_OK) return size == capacity ? 1 : -2;
    if (status == ESP_ERR_NVS_INVALID_LENGTH || status == ESP_ERR_NVS_TYPE_MISMATCH) return -2;
    return -1;
}

bool spool_write_slot(unsigned slot, const uint8_t *record, size_t size)
{
    char key[8];
    key_for(slot, key);
    return nvs_set_blob(handle, key, record, size) == ESP_OK && nvs_commit(handle) == ESP_OK;
}

bool spool_erase_slot(unsigned slot)
{
    char key[8];
    key_for(slot, key);
    const esp_err_t status = nvs_erase_key(handle, key);
    return (status == ESP_OK || status == ESP_ERR_NVS_NOT_FOUND) && nvs_commit(handle) == ESP_OK;
}
