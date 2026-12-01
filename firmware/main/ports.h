#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef struct {
    uint64_t rx, tx, timeouts, errors, overruns;
    uint64_t last_rx, last_tx, last_modbus_reply;
} port_stats_t;
void ports_install_driver(int port);
void ports_init(void);
void port_crc_error(int p);
void port_modbus_reply(int p);
bool port_busy(int p);
void port_release(int port);
int port_read(int port, void *buf, size_t cap, unsigned ms);
int port_write(int port, const void *data, size_t len);
int port_flush_input(int port);
bool port_configure(int port, uint32_t baud, uint8_t data_bits, uint8_t parity, uint8_t stop_bits);
port_stats_t port_stats(int port);
