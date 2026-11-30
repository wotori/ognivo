#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "cJSON.h"
void spool_start(void);
void spool_sample(int status,int16_t temp,uint16_t rh);
cJSON *spool_batch(void);
void spool_ack(const cJSON *ids);
uint32_t spool_dropped(void);
