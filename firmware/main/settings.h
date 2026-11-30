#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { uint32_t baud; uint8_t data, parity, stop, enabled; } uart_setting_t;
typedef struct {
    uart_setting_t uart[2];
    uint32_t dhcp,address,mask,gateway,dns[2];
    char hosts[2][128];
    uint16_t ports[2];
    uint32_t revision;
} board_settings_t;
bool settings_init(void);
uint32_t settings_epoch(void);
board_settings_t settings_current(void);
int settings_action(const char *op,const char *id,uint32_t base,const void *body,size_t n,char *out,size_t cap);
bool settings_ready(void);
