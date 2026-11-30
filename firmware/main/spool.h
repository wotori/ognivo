#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
void spool_start(void);
void spool_sample(int status,int16_t temp,uint16_t rh);
size_t spool_copy_offer(void *out,size_t capacity);
void spool_ack(const char *id);
uint32_t spool_dropped(void);
