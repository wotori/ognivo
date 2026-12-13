#pragma once

#include <stddef.h>
#include "gateway_config.h"

#define GATEWAY_JSON_SIZE 2048

void config_defaults(gateway_config_t *config);
/* On error return a static diagnostic and leave out unchanged. */
const char *config_parse(const char *json, gateway_config_t *out);
bool config_format(const gateway_config_t *config, char *out, size_t capacity);
