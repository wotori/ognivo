/* Native UART driver for exercising the production TCP session and RTU codec. */
#include "gateway_session.h"
#include "ports.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <time.h>

static int uart_fd;
static int expected_port;
static pthread_mutex_t lease = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t released = PTHREAD_COND_INITIALIZER;
static bool claimed;
static const uint8_t ack[] = {0x05, 0x00, 0x8f, 0xff};

int port_claim(int port, unsigned wait)
{
    assert(port == expected_port);
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_nsec += (wait % 1000) * 1000000L;
    deadline.tv_sec += wait / 1000 + deadline.tv_nsec / 1000000000L;
    deadline.tv_nsec %= 1000000000L;
    pthread_mutex_lock(&lease);
    int status = 0;
    while (claimed && status == 0) status = pthread_cond_timedwait(&released, &lease, &deadline);
    assert(status == 0 || status == ETIMEDOUT);
    if (status == 0) claimed = true;
    pthread_mutex_unlock(&lease);
    return status == 0;
}
void port_release(int port)
{
    pthread_mutex_lock(&lease);
    assert(port == expected_port && claimed);
    claimed = false;
    pthread_cond_signal(&released);
    pthread_mutex_unlock(&lease);
}
static void *poll_once(void *unused)
{
    (void)unused;
    assert(port_claim(2, 0));
    ognivo_sample();
    port_release(2);
    puts("poll finished");
    fflush(stdout);
    return NULL;
}
void port_discard_input(int port)
{
    assert(port == expected_port && claimed);
    uint8_t byte;
    while (recv(uart_fd, &byte, 1, MSG_DONTWAIT) == 1) {}
}
int port_write(int port, const void *data, size_t len)
{
    assert(port == expected_port && claimed);
    return (int)write(uart_fd, data, len);
}
int port_read(int port, void *data, size_t cap, unsigned ms)
{
    assert(port == expected_port && claimed);
    struct pollfd p = { .fd = uart_fd, .events = POLLIN };
    int n = poll(&p, 1, (int)ms);
    return n > 0 ? (int)read(uart_fd, data, cap) : n;
}

void board_start(void) {}
void board_sample(int status, int16_t t, uint16_t h) { (void)status; (void)t; (void)h; }
/* The native core static archive retains an unwind reference despite panic=abort. */
void rust_eh_personality(void) { abort(); }

static gateway_config_t settings;
const gateway_config_t *gateway_config_active(void) { return &settings; }
void port_delay_ms(unsigned ms) { poll(NULL, 0, (int)ms); }
void port_frame_error(int port, bool timeout) { (void)timeout; assert(port == 2 && claimed); }

int main(int argc, char **argv)
{
    if (argc != 9) return 2;
    signal(SIGPIPE, SIG_IGN);
    gateway_port_config_t cfg = {0};
    cfg.mode = (uint8_t)atoi(argv[1]);
    expected_port = atoi(argv[2]);
    cfg.tcp_port = (uint16_t)atoi(argv[3]);
    snprintf(cfg.peer_ipv4, sizeof(cfg.peer_ipv4), "%s", argv[4]);
    uart_fd = atoi(argv[5]);
    int sessions = atoi(argv[6]);
    bool local_poll = atoi(argv[8]) != 0;
    pthread_t sensor;
    cfg.modbus_unit = local_poll ? 1 : 9;
    settings.ports[1].baud = 9600;
    settings.ports[1].parity = 'N';
    settings.ports[1].stop_bits = 1;
    if (cfg.mode != GATEWAY_MODBUS_SERVER) {
        cfg.greeting_len = 36;
        for (unsigned i = 0; i < cfg.greeting_len; i++) cfg.greeting[i] = (uint8_t)(3 + 19 * i);
        if (atoi(argv[7])) { cfg.ack_len = sizeof(ack); memcpy(cfg.ack, ack, sizeof(ack)); }
    }
    if (cfg.mode == GATEWAY_RAW_CLIENT) {
        for (int i = 0; i < sessions; i++) {
            int fd = gateway_connect_client(&cfg);
            if (fd < 0) return 4;
            gateway_serve(fd, expected_port, &cfg);
            close(fd);
        }
    } else {
        int fd = gateway_listen(&cfg);
        if (fd < 0) return 5;
        struct sockaddr_in addr;
        socklen_t n = sizeof(addr);
        assert(getsockname(fd, (struct sockaddr *)&addr, &n) == 0);
        printf("%u\n", (unsigned)ntohs(addr.sin_port));
        fflush(stdout);
        if (local_poll) assert(pthread_create(&sensor, NULL, poll_once, NULL) == 0);
        for (int i = 0; i < sessions; i++)
            if (!gateway_accept_session(fd, expected_port, &cfg)) return 6;
        if (local_poll) assert(pthread_join(sensor, NULL) == 0);
        close(fd);
    }
    assert(!claimed);
    return 0;
}
