/* POSIX socket path shared by ESP-IDF and the native transport tests. */
#include "gateway_session.h"
#include "ports.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef ESP_PLATFORM
#include "lwip/inet.h"
#include "lwip/sockets.h"
#else
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#endif

enum { IO_TIMEOUT_MS = 2000, CONNECT_TIMEOUT_MS = 5000, SERVER_IDLE_MS = 60000 };

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool would_block(void)
{
    return errno == EWOULDBLOCK || errno == EAGAIN || errno == EINTR;
}

static bool wait_ready(int fd, bool write_side, int64_t deadline)
{
    for (;;) {
        int64_t left = deadline - now_ms();
        if (left <= 0) return false;
        struct timeval wait = { .tv_sec = left / 1000, .tv_usec = (left % 1000) * 1000 };
        fd_set set;
        FD_ZERO(&set);
        FD_SET(fd, &set);
        int n = select(fd + 1, write_side ? NULL : &set, write_side ? &set : NULL, NULL, &wait);
        if (n >= 0 || errno != EINTR) return n > 0;
    }
}

static bool send_all(int fd, const uint8_t *data, size_t size)
{
    int64_t deadline = now_ms() + IO_TIMEOUT_MS;
    while (size > 0) {
        if (!wait_ready(fd, true, deadline)) return false;
        int flags = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
        flags |= MSG_NOSIGNAL;
#endif
        ssize_t n = send(fd, data, size, flags);
        if (n < 0 && would_block()) continue;
        if (n <= 0) return false;
        data += n;
        size -= (size_t)n;
    }
    return true;
}

static bool receive_exact(int fd, uint8_t *data, size_t size, int64_t deadline)
{
    while (size > 0) {
        if (!wait_ready(fd, false, deadline)) return false;
        ssize_t n = recv(fd, data, size, MSG_DONTWAIT);
        if (n < 0 && would_block()) continue;
        if (n <= 0) return false;
        data += n;
        size -= (size_t)n;
    }
    return true;
}

bool gateway_accepts_peer(const gateway_port_config_t *config, uint32_t peer)
{
    struct in_addr allowed;
    return peer != 0 && inet_pton(AF_INET, config->peer_ipv4, &allowed) == 1
        && allowed.s_addr == peer;
}

int gateway_connect_client(const gateway_port_config_t *config)
{
    struct sockaddr_in remote = { .sin_family = AF_INET, .sin_port = htons(config->tcp_port) };
    if (inet_pton(AF_INET, config->peer_ipv4, &remote.sin_addr) != 1) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return -1;
    if (fcntl(fd, F_SETFL, O_NONBLOCK) == 0) {
        int result = connect(fd, (struct sockaddr *)&remote, sizeof(remote));
        if (result == 0) return fd;
        if (errno == EINPROGRESS && wait_ready(fd, true, now_ms() + CONNECT_TIMEOUT_MS)) {
            int error;
            socklen_t len = sizeof(error);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) == 0 && error == 0) return fd;
        }
    }
    close(fd);
    return -1;
}

static bool identify(int fd, const gateway_port_config_t *config)
{
    uint8_t reply[sizeof(config->ack)];
    if (config->greeting_len > sizeof(config->greeting) || config->ack_len > sizeof(reply))
        return false;
    return send_all(fd, config->greeting, config->greeting_len)
        && receive_exact(fd, reply, config->ack_len, now_ms() + IO_TIMEOUT_MS)
        && memcmp(reply, config->ack, config->ack_len) == 0;
}

static void serve_raw(int fd, int port, const gateway_port_config_t *config)
{
    if (!port_claim(port, 0)) return;
    port_discard_input(port);
    if (identify(fd, config)) {
        uint8_t data[256];
        int64_t last_activity = now_ms();
        while (config->mode == GATEWAY_RAW_CLIENT || now_ms() - last_activity < SERVER_IDLE_MS) {
            ssize_t n = recv(fd, data, sizeof(data), MSG_DONTWAIT);
            if (n == 0 || (n < 0 && !would_block())) break;
            if (n > 0) {
                if (port_write(port, data, (size_t)n) != n) break;
                last_activity = now_ms();
            }
            int read = port_read(port, data, sizeof(data), 10);
            if (read < 0) break;
            if (read > 0) {
                if (!send_all(fd, data, (size_t)read)) break;
                last_activity = now_ms();
            }
        }
    }
    port_release(port);
}

static void serve_modbus(int fd, int port, uint8_t unit)
{
    uint8_t request[260], reply[260];
    for (;;) {
        if (!receive_exact(fd, request, 1, now_ms() + SERVER_IDLE_MS)) return;
        int64_t deadline = now_ms() + IO_TIMEOUT_MS;
        if (!receive_exact(fd, request + 1, 5, deadline)) return;
        int size = ognivo_tcp_length(request);
        if (size < 8 || size > (int)sizeof(request)) return;
        if (!receive_exact(fd, request + 6, (size_t)size - 6, deadline)) return;
        bool bus_ready = port_claim(port, 250);
        int len = ognivo_modbus(request, (size_t)size, reply, unit, bus_ready);
        if (bus_ready) port_release(port);
        if (len <= 0 || !send_all(fd, reply, (size_t)len)) return;
    }
}

void gateway_serve(int fd, int port, const gateway_port_config_t *config)
{
    int enable = 1;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &enable, sizeof(enable));
#ifdef TCP_KEEPIDLE
    int idle = 30, interval = 10, probes = 3;
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &probes, sizeof(probes));
#endif
    if (config->mode == GATEWAY_MODBUS_SERVER && port == 2)
        serve_modbus(fd, port, config->modbus_unit);
    else if (config->mode == GATEWAY_RAW_SERVER || config->mode == GATEWAY_RAW_CLIENT)
        serve_raw(fd, port, config);
}

int gateway_listen(const gateway_port_config_t *config)
{
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(config->tcp_port) };
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return -1;
    int enable = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(fd, 1) == 0) return fd;
    close(fd);
    return -1;
}

bool gateway_accept_session(int listener, int port, const gateway_port_config_t *config)
{
    struct sockaddr_in peer;
    socklen_t len = sizeof(peer);
    int client = accept(listener, (struct sockaddr *)&peer, &len);
    if (client < 0) return errno == EINTR;
    if (gateway_accepts_peer(config, peer.sin_addr.s_addr)) gateway_serve(client, port, config);
    close(client);
    return true;
}
