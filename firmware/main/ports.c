#include "spool.h"
#include "ports.h"
#include "settings.h"
#include "identity.h"
#include <errno.h>
#include <string.h>
#include "driver/uart.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "nvs.h"

static SemaphoreHandle_t lock[3];
static port_stats_t stats[3];
static portMUX_TYPE stats_lock = portMUX_INITIALIZER_UNLOCKED;
static uint32_t bench_peer;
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
typedef struct { QueueHandle_t requests; SemaphoreHandle_t completed; line_t line; } port_worker_t;
static port_worker_t workers[3];

extern int64_t ognivo_port_raw_deadline(int64_t now_us);
extern uint32_t ognivo_port_rtu_gap(const line_t *line);
extern bool ognivo_port_write_fits(const line_t *line, size_t len);

static int write_uart(int p, const uint8_t *data, size_t size, const line_t *line)
{
    if (!ognivo_port_write_fits(line, size)) return -1;
    // Let the SDK refill the FIFO from its interrupt to keep RTU frames contiguous.
    int sent = uart_write_bytes(p, data, size);
    if (sent > 0) COUNT(p, tx, sent);
    esp_err_t drained = uart_wait_tx_done(p, pdMS_TO_TICKS(5000));
    return sent == (int)size && drained == ESP_OK ? sent : -1;
}

static int configure_uart(int p, port_worker_t *worker, const line_t *line)
{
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
                result=uart_read_bytes(p,request->read,request->size,pdMS_TO_TICKS(request->wait_ms));
                if (result>0) COUNT(p,rx,result);
                break;
            case IO_WRITE:
                result=write_uart(p,request->write,request->size,&worker->line);
                break;
            case IO_FLUSH:
                result=uart_flush_input(p)==ESP_OK ? 0 : -1;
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

// Called with the exclusive port lock. Bound both the reply and the recovery drain.
int bus_rtu(int p, const uint8_t *tx, size_t len, uint8_t *reply, size_t cap)
{
    if (port_flush_input(p)!=0) return -1;
    unsigned gap_ms=ognivo_port_rtu_gap(&workers[p].line);
    vTaskDelay(pdMS_TO_TICKS(gap_ms));
    if (port_write(p, tx, len) < 0) return -1;
    int n = port_read(p, reply, 1, ognivo_port_first_byte_ms());
    if (n == 1) {
        while ((size_t)n < cap) {
            int got = port_read(p, reply+n, 1, gap_ms);
            if (got <= 0) break;
            n += got;
        }
        return n;
    }
    COUNT(p, timeouts, 1);
    vTaskDelay(pdMS_TO_TICKS(500));
    port_flush_input(p);
    return -1;
}

void board_sample(int status, int16_t t, uint16_t rh)
{
    spool_sample(status,t,rh);
    if (status == 0) ESP_LOGI("sht30", "temperature_x10=%d humidity_x10=%u", (int)t, (unsigned)rh);
    else ESP_LOGD("sht30", "no valid sample");
}

static void poll_sensor(void *args)
{
    for (;;) {
        if (port_claim(2, 10)) { if (!settings_ready() || (settings_current().uart[1].enabled==2 && settings_permit(1,4,0,1))) ognivo_sample(); port_release(2); }
        vTaskDelay(pdMS_TO_TICKS(10000));
    }
}

static int recv_exact(int fd, uint8_t *buf, int size)
{
    int count = 0;
    int64_t end = esp_timer_get_time() + 2000000;
    while (count < size && esp_timer_get_time() < end) {
        int n = recv(fd, buf+count, size-count, 0);
        if (n <= 0) return -1;
        count += n;
    }
    return count == size ? count : -1;
}
static bool send_all(int fd, const uint8_t *buf, int len)
{
    while (len > 0) {
        int n = send(fd, buf, len, 0);
        if (n <= 0) return false;
        buf += n;
        len -= n;
    }
    return true;
}
static void serve_modbus(int fd)
{
    uint8_t req[260], reply[260];
    while (recv_exact(fd, req, 6) == 6) {
        int size = ognivo_tcp_length(req);
        if (size < 8 || size > sizeof(req) || recv_exact(fd,req+6,size-6)<0) break;
        if (!port_claim(2,250)) break;
        int count = settings_ready() && settings_current().uart[1].enabled==2 ? ognivo_modbus(req,size,reply) : -1;
        port_release(2);
        if (count <= 0 || !send_all(fd,reply,count)) break;
    }
}
static void serve_raw(int fd)
{
    if (!port_claim(1,0)) return;
    if (!settings_ready() || !settings_current().uart[0].enabled) { port_release(1); return; }
    if (port_flush_input(1)!=0) { port_release(1); return; }
    uint8_t buf[256];
    int64_t deadline = ognivo_port_raw_deadline(esp_timer_get_time());
    while (esp_timer_get_time() < deadline) {
        int n = recv(fd,buf,sizeof(buf),MSG_DONTWAIT);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) break;
        if (n > 0 && port_write(1,buf,n) != n) break;
        n = port_read(1,buf,sizeof(buf),10);
        if (n < 0 || (n > 0 && !send_all(fd,buf,n))) break;
    }
    port_release(1);
}

static void listener(void *arg)
{
    int p = (int)(intptr_t)arg;
    struct sockaddr_in addr = {.sin_family=AF_INET,.sin_port=htons(p == 1 ? 4001 : 1502)};
    for (;;) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0 && bind(fd,(struct sockaddr *)&addr,sizeof(addr)) == 0 && listen(fd,1) == 0) {
            for (;;) {
                struct sockaddr_in peer;
                socklen_t plen = sizeof(peer);
                int client = accept(fd,(struct sockaddr *)&peer,&plen);
                if (client < 0) break;
                struct sockaddr_in dst; socklen_t dlen=sizeof(dst); esp_netif_ip_info_t ip;
                if (peer.sin_addr.s_addr == bench_peer && getsockname(client,(struct sockaddr *)&dst,&dlen)==0 &&
                    esp_netif_get_ip_info(ethernet,&ip)==ESP_OK && dst.sin_addr.s_addr==ip.ip.addr) {
                    struct timeval timeout = {.tv_sec=2};
                    setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
                    setsockopt(client,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
                    if (p==1) serve_raw(client); else serve_modbus(client);
                }
                close(client);
            }
        }
        if (fd >= 0) close(fd);
        vTaskDelay(pdMS_TO_TICKS(2000));
    }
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
    for(int p=1;p<=2;p++)ESP_ERROR_CHECK(xTaskCreate(monitor_uart,p==1?"uart1-events":"uart2-events",2048,(void*)(intptr_t)p,5,NULL)==pdPASS?ESP_OK:ESP_ERR_NO_MEM);
}
void ports_start(void)
{
    nvs_handle_t h;
    if (nvs_open_from_partition("factory","board",NVS_READONLY,&h) == ESP_OK) {
        char ip[16]; size_t size=sizeof(ip);
        struct in_addr addr;
        if (nvs_get_str(h,"bench_peer",ip,&size)==ESP_OK && inet_pton(AF_INET,ip,&addr)==1 && addr.s_addr!=0) {
            bench_peer = addr.s_addr;
            for (int p=1;p<=2;p++) ESP_ERROR_CHECK(xTaskCreate(listener,p==1?"raw232":"modbus",5120,(void *)(intptr_t)p,4,NULL)==pdPASS?ESP_OK:ESP_ERR_NO_MEM);
        }
        nvs_close(h);
    }
    ESP_ERROR_CHECK(xTaskCreate(poll_sensor,"poll485",4096,NULL,4,NULL)==pdPASS?ESP_OK:ESP_ERR_NO_MEM);
}
