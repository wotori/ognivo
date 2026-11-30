#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef struct { uint64_t rx, tx, timeouts, errors, overruns; } port_stats_t;
void ports_install_driver(int port);
void ports_init(void);
void ports_start(void);
void port_crc_error(int p);
bool port_busy(int p);
int port_claim(int port, unsigned wait_ms);
void port_release(int port);
bool port_claim_maintenance(uint32_t wait_ms);
void port_release_maintenance(void);
int port_read(int port, void *buf, size_t cap, unsigned ms);
int port_write(int port, const void *data, size_t len);
int port_flush_input(int port);
bool port_configure(int port, uint32_t baud, uint8_t data_bits, uint8_t parity, uint8_t stop_bits);
uint32_t ognivo_port_first_byte_ms(void);
uint32_t ognivo_port_exchange_gap(void);
int bus_rtu(int port, const uint8_t *tx, size_t len, uint8_t *reply, size_t cap);
port_stats_t port_stats(int port);
void ognivo_sample(void);
int ognivo_tcp_length(const uint8_t *header);
int ognivo_modbus(const uint8_t *data, size_t len, uint8_t *out);
