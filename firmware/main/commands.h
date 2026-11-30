#pragma once
#include "cJSON.h"
cJSON *device_status(void);
cJSON *device_config(void);
cJSON *run_remote_job(const cJSON *message,const char *relay_host);
