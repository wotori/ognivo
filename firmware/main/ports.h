#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef struct { uint64_t rx, tx, timeouts, errors, overruns; } port_stats_t;
void ports_start(void);
int port_claim(int port, unsigned wait_ms);
void port_release(int port);
void port_delay_ms(unsigned ms);
void port_frame_error(int port, bool timeout);
void port_discard_input(int port);
int port_read(int port, void *buf, size_t cap, unsigned ms);
int port_write(int port, const void *data, size_t len);
port_stats_t port_stats(int port);
void ognivo_sample(void);
int ognivo_tcp_length(const uint8_t *header);
int ognivo_modbus(const uint8_t *data, size_t len, uint8_t *out, uint8_t unit, bool bus_ready);
