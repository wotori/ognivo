#pragma once
#include <stdbool.h>
#include <stdint.h>
typedef struct {uint32_t size,epoch;uint8_t sha[32];char version[32];} manifest_t;
bool manifest_verify(const char *jws,const char *public_pem,manifest_t *result);
