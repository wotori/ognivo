#include "nvs.h"
#include <stdbool.h>
#include <stdio.h>

bool command_store_open(nvs_handle_t *handle)
{
    return nvs_open_from_partition("runtime", "commands", NVS_READWRITE, handle) == ESP_OK;
}

void command_store_close(nvs_handle_t handle)
{
    nvs_close(handle);
}

int command_store_read(nvs_handle_t handle, unsigned slot, void *data, size_t size)
{
    char key[12];
    snprintf(key, sizeof(key), "r%u", slot);
    esp_err_t result = nvs_get_blob(handle, key, data, &size);
    if (result == ESP_ERR_NVS_NOT_FOUND) return 0;
    return result == ESP_OK && size != 0 ? (int)size : -1;
}

bool command_store_write(nvs_handle_t handle, unsigned slot, const void *data, size_t size)
{
    char key[12];
    snprintf(key, sizeof(key), "r%u", slot);
    return nvs_set_blob(handle, key, data, size) == ESP_OK && nvs_commit(handle) == ESP_OK;
}
