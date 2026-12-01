#pragma once
#include "board.h"
#include "lwip/sockets.h"

typedef struct {
    uint8_t uplink;
    board_ipv4_path_t path;
    struct ifreq interface;
} network_route_t;

bool network_route_read(uint8_t uplink, network_route_t *route);
bool network_route_current(const network_route_t *route);
bool network_route_bind(int socket, const network_route_t *route);
int network_route_tcp(const network_route_t *route, const struct sockaddr_in *peer);

// This scope borrows a route until the synchronous SDK call returns.
const network_route_t *network_dns_scope(const network_route_t *route);
