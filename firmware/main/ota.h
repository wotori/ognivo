#pragma once
#include "esp_http_server.h"
#include "cJSON.h"

cJSON *ota_lookup(const char *id);
esp_err_t ota_route(httpd_req_t *r);
