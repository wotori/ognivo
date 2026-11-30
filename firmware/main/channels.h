#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"

typedef struct ognivo_channels ognivo_channels_t;

ognivo_channels_t *ognivo_channels_new(size_t port_limit, size_t chunk_limit);
void ognivo_channels_free(ognivo_channels_t *channels);
void ognivo_channels_expire(ognivo_channels_t *channels);

cJSON *channel_command(ognivo_channels_t *channels, const cJSON *msg, const char **response_type);
cJSON *channel_sample(ognivo_channels_t *channels, int port);
