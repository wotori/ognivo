#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_netif.h"
typedef struct {
    char id[37], serial[32], host[128], relay_host[128], relay_port[6], ap_pass[64];
    char admin_salt[33], admin_hash[65];
    char local_cert[2048], local_key[2048], client_cert[6144], client_key[2048], ca[2048], release_pub[512];
    char enroll_port[6];
    char renew_port[6];
    char time_port[6], time_pub[200];
} device_identity_t;
extern device_identity_t unit;
extern char boot_id[37];
extern esp_netif_t *ethernet;
bool trusted_time(void);
void management_start(void);
