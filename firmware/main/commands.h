#pragma once
#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"
cJSON *device_status(void);
cJSON *device_config(void);
cJSON *run_remote_job(const uint8_t *data,size_t len,const char *relay_host);
