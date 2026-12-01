#include "network_dns.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "lwip/api.h"
#include <string.h>

bool network_route_read(uint8_t uplink, network_route_t *route)
{
    route->uplink = uplink;
    return board_uplink_path(uplink, &route->path) &&
        board_uplink_interface(uplink, &route->interface) && network_route_current(route);
}

bool network_route_current(const network_route_t *route)
{
    board_ipv4_path_t path;
    return board_uplink_path(route->uplink, &path) && memcmp(&path, &route->path, sizeof(path)) == 0;
}

bool network_route_bind(int fd, const network_route_t *route)
{
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = route->path.address};
    return network_route_current(route) &&
        setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, &route->interface, sizeof(route->interface)) == 0 &&
        bind(fd, (const struct sockaddr *)&local, sizeof(local)) == 0;
}

#if CONFIG_LWIP_HOOK_NETCONN_EXT_RESOLVE_CUSTOM
// The netconn hook runs on its caller's task, before handing work to lwIP.
static __thread const network_route_t *dns_route;

const network_route_t *network_dns_scope(const network_route_t *route)
{
    const network_route_t *previous = dns_route;
    dns_route = route;
    return previous;
}

extern uint32_t ognivo_dns_resolve(const char *name, const network_route_t *route,
                                  const uint32_t servers[2], uint16_t id);
extern int ports_tcp_recv(int fd, void *buf, size_t size, uint32_t timeout_ms);

int lwip_hook_netconn_external_resolve(const char *name, ip_addr_t *address, u8_t addrtype, err_t *error)
{
    ip_addr_t numeric;
    if (!dns_route || ipaddr_aton(name, &numeric)) return 0;
    *error = ERR_VAL;
#if LWIP_IPV6
    if (addrtype == NETCONN_DNS_IPV6) return 1;
#endif
    uint32_t servers[2];
    board_uplink_dns(dns_route->uplink, servers);
    uint32_t ip = ognivo_dns_resolve(name, dns_route, servers, (uint16_t)esp_random());
    if (ip && network_route_current(dns_route)) {
        ip_addr_set_ip4_u32(address, ip);
        *error = ERR_OK;
    }
    return 1;
}

static bool read_exact(int fd, uint8_t *out, size_t length, int64_t deadline)
{
    size_t offset = 0;
    while (offset < length) {
        int64_t remaining = deadline - esp_timer_get_time();
        if (remaining <= 0) return false;
        int received = ports_tcp_recv(fd, out + offset, length - offset, (remaining + 999) / 1000);
        if (received <= 0) return false;
        offset += received;
    }
    return true;
}

static size_t exchange_tcp(int fd, const uint8_t *query, size_t length, uint8_t *out, size_t capacity)
{
    // Rust bounds the question to the DNS header, one name and its type and class.
    uint8_t frame[2 + 12 + 255 + 4];
    if (length > sizeof(frame) - 2) return 0;
    frame[0] = length >> 8;
    frame[1] = length;
    memcpy(frame + 2, query, length);
    const int64_t deadline = esp_timer_get_time() + 1500000;
    for (size_t sent = 0; sent < length + 2;) {
        int64_t remaining = deadline - esp_timer_get_time();
        if (remaining <= 0) return 0;
        struct timeval timeout = {.tv_sec = remaining / 1000000, .tv_usec = remaining % 1000000};
        if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) return 0;
        int count = send(fd, frame + sent, length + 2 - sent, 0);
        if (count <= 0) return 0;
        sent += count;
    }
    if (!read_exact(fd, frame, 2, deadline)) return 0;
    size_t size = ((size_t)frame[0] << 8) | frame[1];
    return size && size <= capacity && read_exact(fd, out, size, deadline) ? size : 0;
}

size_t ognivo_dns_exchange(const network_route_t *route, uint32_t server, bool tcp,
                           const uint8_t *query, size_t length, uint8_t *out, size_t capacity)
{
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(53), .sin_addr.s_addr = server};
    int fd = tcp ? network_route_tcp(route, &peer) : socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    size_t size = 0;
    if (tcp) {
        size = exchange_tcp(fd, query, length, out, capacity);
    } else if (network_route_bind(fd, route) &&
               connect(fd, (const struct sockaddr *)&peer, sizeof(peer)) == 0 &&
               send(fd, query, length, 0) == (int)length) {
        int received = ports_tcp_recv(fd, out, capacity, 1200);
        if (received > 0) size = received;
    }
    close(fd);
    return network_route_current(route) ? size : 0;
}
#else
const network_route_t *network_dns_scope(const network_route_t *route)
{
    (void)route;
    return NULL;
}
#endif
