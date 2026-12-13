#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "gateway_config.h"

/* IPv4 address in network byte order. */
bool gateway_accepts_peer(const gateway_port_config_t *config, uint32_t peer);
int gateway_listen(const gateway_port_config_t *config);
bool gateway_accept_session(int listener, int port, const gateway_port_config_t *config);
int gateway_connect_client(const gateway_port_config_t *config);
void gateway_serve(int fd, int port, const gateway_port_config_t *config);
