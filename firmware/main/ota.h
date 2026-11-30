#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_http_server.h"
#include "cJSON.h"

typedef struct {
    uint32_t state;
    uint32_t progress;
    const char *active_slot;
    const char *app_version;
    char id[37];
    char reason[40];
} ota_report_t;

void ota_boot_health(void);
cJSON *ota_lookup(const char *id);
esp_err_t ota_route(httpd_req_t *r);
bool ota_read_report(const char *id, ota_report_t *out);
bool ota_download(const char *id,const char *jws,const char *release,const char *token,
                  uint16_t port,const char *relay_host,ota_report_t *out);
