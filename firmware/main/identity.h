#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_netif.h"
typedef struct {
    char id[37], serial[32], host[128], relay_host[128], relay_port[6], ap_pass[64];
    char admin_salt[33], admin_hash[65];
    char local_cert[2048], local_key[2048], client_cert[2048], client_key[2048], ca[2048], release_pub[512];
} device_identity_t;
extern device_identity_t unit;
extern char boot_id[37];
extern esp_netif_t *ethernet;
void uuid_v4(char out[37]);
bool valid_uuid(const char *value);
bool identity_init(void);
bool trusted_time(void);
bool service_set_time(int64_t epoch);
void relay_start(void);
void management_start(void);
extern bool relay_online;
