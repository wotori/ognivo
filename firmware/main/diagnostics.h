#pragma once
#include <stdbool.h>
typedef enum {DIAG_BOOT,DIAG_ETHERNET_IP,DIAG_RELAY_UP,DIAG_RELAY_DOWN,DIAG_TRIAL,DIAG_AP,DIAG_SENSOR,DIAG_OTA} diag_code_t;
void diag_event(diag_code_t code,bool success);
