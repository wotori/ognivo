#include "board.h"
#include "network_dns.h"
#include "ports.h"
#include "identity.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include "driver/uart.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/netdb.h"
#include "lwip/sockets.h"
#include "nvs.h"
#include "sdkconfig.h"

_Static_assert(CONFIG_LWIP_MAX_SOCKETS >= 16, "Reserve eight lwIP sockets for management and system traffic");

static SemaphoreHandle_t lock[3];
static portMUX_TYPE wake_mux = portMUX_INITIALIZER_UNLOCKED;
static portMUX_TYPE mirror_mux = portMUX_INITIALIZER_UNLOCKED;

void ports_mirror_lock(void) { portENTER_CRITICAL(&mirror_mux); }
void ports_mirror_unlock(void) { portEXIT_CRITICAL(&mirror_mux); }

void ports_wake_lock(void) { portENTER_CRITICAL(&wake_mux); }
void ports_wake_unlock(void) { portEXIT_CRITICAL(&wake_mux); }
static port_stats_t stats[3];
static portMUX_TYPE stats_lock = portMUX_INITIALIZER_UNLOCKED;
#define COUNT(p, field, n) do { portENTER_CRITICAL(&stats_lock); stats[p].field += (n); portEXIT_CRITICAL(&stats_lock); } while (0)

static QueueHandle_t events[3];
#ifndef OGNIVO_CARGO_APP
void ports_install_driver(int p){ESP_ERROR_CHECK(uart_driver_install(p,4096,0,32,&events[p],0));}
#else
void ports_attach_event_queue(int p, QueueHandle_t queue) { events[p] = queue; }
#endif
static void monitor_uart(void *arg){
    int p=(int)(intptr_t)arg;uart_event_t event;
    for(;;)if(xQueueReceive(events[p],&event,portMAX_DELAY)==pdTRUE){
        if(event.type==UART_FIFO_OVF||event.type==UART_BUFFER_FULL)COUNT(p,overruns,1);
    }
}
void port_crc_error(int p){COUNT(p,errors,1);}

static uint64_t diagnostic_stamp(void)
{
    // Zero means no completed I/O since boot.
    return 1 + (uint64_t)(esp_timer_get_time() / 1000);
}

void port_modbus_reply(int p)
{
    uint64_t stamp = diagnostic_stamp();
    portENTER_CRITICAL(&stats_lock);
    stats[p].last_modbus_reply = stamp;
    portEXIT_CRITICAL(&stats_lock);
}

bool port_busy(int p){return lock[p] && xSemaphoreGetMutexHolder(lock[p])!=NULL;}
port_stats_t port_stats(int p)
{
    portENTER_CRITICAL(&stats_lock);
    port_stats_t copy = stats[p];
    portEXIT_CRITICAL(&stats_lock);
    return copy;
}
bool port_lock(int p, uint32_t ms)
{
    return (p == 1 || p == 2) && xSemaphoreTake(lock[p], pdMS_TO_TICKS(ms)) == pdTRUE;
}
void port_release(int p) { xSemaphoreGive(lock[p]); }

typedef struct { uint32_t baud; uint8_t bits, parity, stop; } line_t;
typedef enum { IO_READ, IO_WRITE, IO_FLUSH, IO_CONFIGURE } operation_t;
typedef struct {
    operation_t operation;
    void *read;
    const void *write;
    size_t size;
    uint32_t wait_ms;
    line_t line;
    int result;
} port_request_t;
typedef struct {
    QueueHandle_t requests;
    SemaphoreHandle_t completed;
    line_t line;
    uint64_t flushed_overruns;
} port_worker_t;
static port_worker_t workers[3];

extern bool ognivo_port_write_fits(const line_t *line, size_t len);

static bool flush_uart(int p, port_worker_t *worker)
{
    portENTER_CRITICAL(&stats_lock);
    uint64_t overruns = stats[p].overruns;
    portEXIT_CRITICAL(&stats_lock);
    if (uart_flush_input(p) != ESP_OK) return false;
    // A new event during the flush is still pending for the next read.
    worker->flushed_overruns = overruns;
    return true;
}

static int read_uart(int p, port_worker_t *worker, const port_request_t *request)
{
    portENTER_CRITICAL(&stats_lock);
    bool clean = worker->flushed_overruns == stats[p].overruns;
    portEXIT_CRITICAL(&stats_lock);
    int received = clean
        ? uart_read_bytes(p, request->read, request->size, pdMS_TO_TICKS(request->wait_ms))
        : -1;
    uint64_t stamp = received > 0 ? diagnostic_stamp() : 0;
    portENTER_CRITICAL(&stats_lock);
    clean = worker->flushed_overruns == stats[p].overruns;
    if (clean && received > 0) {
        stats[p].rx += received;
        stats[p].last_rx = stamp;
    }
    portEXIT_CRITICAL(&stats_lock);
    if (!clean) {
        flush_uart(p, worker);
        return -1;
    }
    return received;
}

static int write_uart(int p, const uint8_t *data, size_t size, const line_t *line)
{
    if (!ognivo_port_write_fits(line, size)) return -1;
    // Let the SDK refill the FIFO from its interrupt to keep RTU frames contiguous.
    int sent = uart_write_bytes(p, data, size);
    esp_err_t drained = uart_wait_tx_done(p, pdMS_TO_TICKS(5000));
    bool completed = sent == (int)size && drained == ESP_OK;
    if (sent > 0) {
        uint64_t stamp = completed ? diagnostic_stamp() : 0;
        portENTER_CRITICAL(&stats_lock);
        stats[p].tx += sent;
        if (stamp) stats[p].last_tx = stamp;
        portEXIT_CRITICAL(&stats_lock);
    }
    return completed ? sent : -1;
}

static int configure_uart(int p, port_worker_t *worker, const line_t *line)
{
    if (uart_wait_tx_done(p, pdMS_TO_TICKS(5000)) != ESP_OK) return -1;
    if (uart_set_baudrate(p,line->baud)!=ESP_OK ||
        uart_set_word_length(p,line->bits==7 ? UART_DATA_7_BITS : UART_DATA_8_BITS)!=ESP_OK ||
        uart_set_parity(p,line->parity==0 ? UART_PARITY_DISABLE : line->parity==1 ? UART_PARITY_ODD : UART_PARITY_EVEN)!=ESP_OK ||
        uart_set_stop_bits(p,line->stop==1 ? UART_STOP_BITS_1 : UART_STOP_BITS_2)!=ESP_OK) return -1;
    worker->line = *line;
    return 0;
}

static void uart_worker(void *arg)
{
    int p=(int)(intptr_t)arg;
    port_worker_t *worker=&workers[p];
    for (;;) {
        port_request_t *request;
        if (xQueueReceive(worker->requests,&request,portMAX_DELAY)!=pdTRUE) continue;
        int result=0;
        switch(request->operation) {
            case IO_READ:
                result=read_uart(p,worker,request);
                break;
            case IO_WRITE:
                result=write_uart(p,request->write,request->size,&worker->line);
                break;
            case IO_FLUSH:
                result=flush_uart(p,worker) ? 0 : -1;
                break;
            case IO_CONFIGURE:
                result=configure_uart(p,worker,&request->line);
                break;
        }
        request->result=result;
        xSemaphoreGive(worker->completed);
    }
}

// Вызывается только владельцем mutex порта. Буфер задачи живёт до завершения запроса.
static int submit(int p, port_request_t *request)
{
    port_worker_t *worker=&workers[p];
    if (xQueueSend(worker->requests,&request,pdMS_TO_TICKS(50))!=pdTRUE) return -1;
    xSemaphoreTake(worker->completed,portMAX_DELAY);
    return request->result;
}

int port_read(int p, void *buf, size_t cap, unsigned ms)
{
    port_request_t request={.operation=IO_READ,.read=buf,.size=cap,.wait_ms=ms};
    return submit(p,&request);
}

int port_write(int p, const void *data, size_t size)
{
    port_request_t request={.operation=IO_WRITE,.write=data,.size=size};
    return submit(p,&request);
}

int port_flush_input(int p)
{
    port_request_t request={.operation=IO_FLUSH};
    return submit(p,&request);
}

bool port_configure(int p, uint32_t baud, uint8_t data_bits, uint8_t parity, uint8_t stop_bits)
{
    port_request_t request={.operation=IO_CONFIGURE,.line={baud,data_bits,parity,stop_bits}};
    return submit(p,&request)==0;
}

// The owner of the port lock may read the last accepted worker configuration.
void port_line(int port, line_t *line) { *line = workers[port].line; }
void port_timeout(int port) { COUNT(port, timeouts, 1); }
void ports_delay(uint32_t ms) { vTaskDelay(pdMS_TO_TICKS(ms)); }

void board_sample(int status, int16_t t, uint16_t rh)
{
    if (status == 0) ESP_LOGI("sht30", "temperature_x10=%d humidity_x10=%u", (int)t, (unsigned)rh);
    else ESP_LOGD("sht30", "no valid sample");
}

static bool wired_address(struct in_addr *address)
{
    esp_netif_ip_info_t ip;
    if (!ethernet || esp_netif_get_ip_info(ethernet, &ip) != ESP_OK || !ip.ip.addr) return false;
    address->s_addr = ip.ip.addr;
    return true;
}

int ports_tcp_listen_wired(uint16_t port)
{
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(port)};
    struct ifreq interface;
    if (!wired_address(&address.sin_addr) || !board_ethernet_interface(&interface)) return -1;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int reuse = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) == 0 &&
        setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, &interface, sizeof(interface)) == 0 &&
        bind(fd, (const struct sockaddr *)&address, sizeof(address)) == 0 &&
        listen(fd, 1) == 0) return fd;
    close(fd);
    return -1;
}

static int wait_socket(int fd, bool write, uint32_t ms)
{
    // lwIP may offset socket descriptors (and its FD macros account for that).
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(fd, &fds);
    struct timeval timeout = {.tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000};
    return select(fd + 1, write ? NULL : &fds, write ? &fds : NULL, NULL, &timeout);
}

int ports_tcp_poll(int fd, uint32_t ms) { return wait_socket(fd, false, ms); }

static bool send_timeout(int fd)
{
    struct timeval timeout = {.tv_sec = 2};
    return setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0;
}

static bool data_keepalive(int fd)
{
    int enabled = 1, idle = 15, interval = 5, count = 3;
    return setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &enabled, sizeof(enabled)) == 0 &&
           setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle)) == 0 &&
           setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval)) == 0 &&
           setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof(count)) == 0;
}

static bool start_tcp(int fd, const struct sockaddr *peer, socklen_t len)
{
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0) return false;
    if (connect(fd, peer, len) != 0) {
        int pending = 0;
        socklen_t size = sizeof(pending);
        if (errno != EINPROGRESS || wait_socket(fd, true, 2000) <= 0 ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &pending, &size) != 0 || pending != 0) return false;
    }
    return fcntl(fd, F_SETFL, 0) == 0 && send_timeout(fd) && data_keepalive(fd);
}

int ports_tcp_connect_on(const char *host, uint16_t port, uint8_t uplink)
{
    network_route_t route;
    if (!network_route_read(uplink, &route)) return -1;
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM};
    char service[6];
    snprintf(service, sizeof(service), "%u", (unsigned)port);
    struct addrinfo *peers;
    const network_route_t *previous = network_dns_scope(&route);
    int status = getaddrinfo(host, service, &hints, &peers);
    network_dns_scope(previous);
    if (status != 0) return -1;
    int connected = -1;
    for (struct addrinfo *peer = peers; peer; peer = peer->ai_next) {
        if (peer->ai_family != AF_INET || peer->ai_addrlen != sizeof(struct sockaddr_in)) continue;
        connected = network_route_tcp(&route, (const struct sockaddr_in *)peer->ai_addr);
        if (connected >= 0 || !network_route_current(&route)) break;
    }
    freeaddrinfo(peers);
    return connected;
}

int network_route_tcp(const network_route_t *route, const struct sockaddr_in *peer)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (network_route_bind(fd, route) && start_tcp(fd, (const struct sockaddr *)peer, sizeof(*peer)) &&
        network_route_current(route)) return fd;
    close(fd);
    return -1;
}

int ports_tcp_accept(int fd, uint32_t *address)
{
    struct sockaddr_in peer;
    socklen_t len = sizeof(peer);
    int client = accept(fd, (struct sockaddr *)&peer, &len);
    if (client < 0) return -1;
    if (len != sizeof(peer) || peer.sin_family != AF_INET || !send_timeout(client) || !data_keepalive(client)) {
        close(client);
        return -1;
    }
    *address = peer.sin_addr.s_addr;
    return client;
}

bool ports_tcp_addresses(int fd, uint32_t *local, uint32_t *wired)
{
    struct sockaddr_in dst;
    socklen_t len = sizeof(dst);
    esp_netif_ip_info_t ip;
    if (getsockname(fd, (struct sockaddr *)&dst, &len) != 0 || len != sizeof(dst) ||
        dst.sin_family != AF_INET || esp_netif_get_ip_info(ethernet, &ip) != ESP_OK) return false;
    *local = dst.sin_addr.s_addr;
    *wired = ip.ip.addr;
    return true;
}

int ports_tcp_recv(int fd, void *buf, size_t size, uint32_t timeout_ms)
{
    if (timeout_ms > 0) {
        struct timeval timeout = {.tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000};
        if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) return -1;
    }
    int n = recv(fd, buf, size, timeout_ms == 0 ? MSG_DONTWAIT : 0);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return -2;
    return n;
}

int ports_tcp_send(int fd, const void *buf, size_t size) { return send(fd, buf, size, 0); }
void ports_tcp_close(int fd) { close(fd); }

uint32_t ports_read_bench_peer(void)
{
    uint32_t result = 0;
    nvs_handle_t h;
    if (nvs_open_from_partition("factory", "board", NVS_READONLY, &h) == ESP_OK) {
        char ip[16];
        size_t size = sizeof(ip);
        struct in_addr addr;
        if (nvs_get_str(h, "bench_peer", ip, &size) == ESP_OK && inet_pton(AF_INET, ip, &addr) == 1) {
            result = addr.s_addr;
        }
        nvs_close(h);
    }
    return result;
}

void ports_launch_tcp(TaskFunction_t raw, TaskFunction_t modbus)
{
    ESP_ERROR_CHECK(xTaskCreate(raw, "raw232", 5120, NULL, 4, NULL) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM);
    ESP_ERROR_CHECK(xTaskCreate(modbus, "modbus", 5120, NULL, 4, NULL) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM);
}

extern void ognivo_tcp_profile(void *index);

static void tcp_profile_task(void *index)
{
    ognivo_tcp_profile(index);
    vTaskDelete(NULL);
}

bool ports_launch_profile(uintptr_t index)
{
    return xTaskCreate(tcp_profile_task, "tcp-profile", 5120, (void *)index, 4, NULL) == pdPASS;
}

void ports_launch_sensor(TaskFunction_t poll, bool uncommissioned)
{
    ESP_ERROR_CHECK(xTaskCreate(poll, "poll485", 4096, (void *)(uintptr_t)uncommissioned, 4, NULL) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM);
}

void ports_init(void)
{
    for (int p=1;p<=2;p++) { lock[p]=xSemaphoreCreateMutex(); ESP_ERROR_CHECK(lock[p]?ESP_OK:ESP_ERR_NO_MEM); }
    for (int p=1;p<=2;p++) {
        port_worker_t *worker=&workers[p];
        worker->line=(line_t){9600,8,0,1};
        worker->requests=xQueueCreate(1,sizeof(port_request_t *));
        worker->completed=xSemaphoreCreateBinary();
        ESP_ERROR_CHECK(worker->requests&&worker->completed ? ESP_OK : ESP_ERR_NO_MEM);
        ESP_ERROR_CHECK(xTaskCreate(uart_worker,p==1?"uart1-io":"uart2-io",4096,(void *)(intptr_t)p,5,NULL)==pdPASS ? ESP_OK : ESP_ERR_NO_MEM);
    }
    // Prioritize draining driver events ahead of handing reads back to callers.
    for(int p=1;p<=2;p++)ESP_ERROR_CHECK(xTaskCreate(monitor_uart,p==1?"uart1-events":"uart2-events",2048,(void*)(intptr_t)p,6,NULL)==pdPASS?ESP_OK:ESP_ERR_NO_MEM);
}
