#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    GATEWAY_DISABLED,
    GATEWAY_RAW_SERVER,
    GATEWAY_RAW_CLIENT,
    GATEWAY_MODBUS_SERVER,
} gateway_mode_t;

typedef struct {
    uint32_t baud;
    uint8_t parity;
    uint8_t stop_bits;
    uint8_t mode;
    char peer_ipv4[16];
    uint16_t tcp_port;
    uint8_t modbus_unit;
    uint16_t greeting_len;
    uint16_t ack_len;
    uint8_t greeting[192];
    uint8_t ack[64];
} gateway_port_config_t;

typedef struct {
    gateway_port_config_t ports[2];
    bool poll_sht30;
} gateway_config_t;

/* The active configuration is immutable until reboot. */
const gateway_config_t *gateway_config_active(void);
void gateway_config_load(void);
void gateway_config_console_start(void);
