#pragma once
#include "esp_http_server.h"
#include "cJSON.h"
esp_err_t api_json(httpd_req_t *r,int status,cJSON *body);
esp_err_t api_error(httpd_req_t *r,int status,const char *code);
bool api_header(httpd_req_t *r,const char *name,char *out,size_t cap);
cJSON *api_body(httpd_req_t *r,size_t limit);
esp_err_t ota_route(httpd_req_t *r);
