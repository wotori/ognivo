#pragma once
#include <stdint.h>
#include "esp_http_server.h"
#include "cJSON.h"
void ota_boot_health(void);
cJSON *ota_lookup(const char *id);
esp_err_t ota_route(httpd_req_t *r);

cJSON *ota_download(const char *id,const char *jws,const char *release,const char *token,
                     uint16_t port,const char *relay_host);
