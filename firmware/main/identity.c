#include "identity.h"
#include <string.h>
#include <sys/time.h>
#include "esp_system.h"
#include "nvs_flash.h"
#include "sdkconfig.h"
#include "nvs.h"

device_identity_t unit;
char boot_id[37];
char *identity_boot_id(void) { return boot_id; }
const char *identity_device_id(void) { return unit.id; }
const char *identity_time_port(void) { return unit.time_port; }
const char *identity_time_key(void)
{
    return strcmp(unit.time_pub, unit.release_pub) == 0 ? "" : unit.time_pub;
}

bool identity_load(void)
{
    if (nvs_flash_init_partition("factory")!=ESP_OK) return false;
    nvs_handle_t h;
    if (nvs_open_from_partition("factory","board",NVS_READONLY,&h)!=ESP_OK) return false;
    bool ok=true;
#define LOAD(field,key) do { size_t n=sizeof(unit.field); if (nvs_get_str(h,key,unit.field,&n)!=ESP_OK || n<2) ok=false; } while(0)
    LOAD(id,"device_id"); LOAD(serial,"serial"); LOAD(host,"host"); LOAD(relay_host,"relay_host"); LOAD(relay_port,"relay_port");
    LOAD(ap_pass,"ap_pass"); LOAD(admin_salt,"admin_salt"); LOAD(admin_hash,"admin_hash");
    LOAD(local_cert,"local_cert"); LOAD(local_key,"local_key");
    size_t cert_size = sizeof(unit.client_cert), key_size = sizeof(unit.client_key);
    esp_err_t cert = nvs_get_str(h, "client_cert", unit.client_cert, &cert_size);
    esp_err_t key = nvs_get_str(h, "client_key", unit.client_key, &key_size);
    if (cert != ESP_ERR_NVS_NOT_FOUND || key != ESP_ERR_NVS_NOT_FOUND) {
        ok = ok && cert == ESP_OK && key == ESP_OK && cert_size > 1 && key_size > 1;
    }
    size_t port_size = sizeof(unit.enroll_port);
    if (nvs_get_str(h, "enroll_port", unit.enroll_port, &port_size) != ESP_OK) {
        unit.enroll_port[0] = 0;
    }
    port_size = sizeof(unit.renew_port);
    if (nvs_get_str(h, "renew_port", unit.renew_port, &port_size) != ESP_OK) {
        unit.renew_port[0] = 0;
    }
    port_size = sizeof(unit.time_port);
    size_t time_key_size = sizeof(unit.time_pub);
    if (nvs_get_str(h, "time_port", unit.time_port, &port_size) != ESP_OK ||
        nvs_get_str(h, "time_pub", unit.time_pub, &time_key_size) != ESP_OK) {
        unit.time_port[0] = 0;
        unit.time_pub[0] = 0;
    }
    LOAD(ca,"ca"); LOAD(release_pub,"release_pub");
    nvs_close(h);
    return ok;
}

bool identity_rtc_retained(void)
{
#if defined(CONFIG_NEWLIB_TIME_SYSCALL_USE_RTC_HRT) || defined(CONFIG_NEWLIB_TIME_SYSCALL_USE_RTC)
    return esp_reset_reason() == ESP_RST_SW;
#else
    return false;
#endif
}

bool identity_clock_floor(int64_t *floor)
{
    nvs_handle_t h;
    esp_err_t error = nvs_open("clock", NVS_READONLY, &h);
    if (error == ESP_OK) {
        error = nvs_get_i64(h, "floor", floor);
        nvs_close(h);
    }
    if (error == ESP_ERR_NVS_NOT_FOUND) {
        *floor = 0;
        return true;
    }
    return error == ESP_OK;
}

bool identity_store_clock_floor(int64_t epoch)
{
    nvs_handle_t h;
    if (nvs_open("clock", NVS_READWRITE, &h) != ESP_OK) return false;
    bool ok = nvs_set_i64(h, "floor", epoch) == ESP_OK && nvs_commit(h) == ESP_OK;
    nvs_close(h);
    return ok;
}

bool identity_set_clock(int64_t epoch)
{
    struct timeval time = {.tv_sec = epoch};
    return settimeofday(&time, NULL) == 0;
}
