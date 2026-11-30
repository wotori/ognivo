#include "diagnostics.h"
#include "identity.h"
#include "settings.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_transport_ssl.h"
#include "esp_transport_ws.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define FRAME_LIMIT 16384
extern bool ognivo_relay_session(esp_transport_handle_t ws, uint8_t *buf, const char *relay_host);
bool relay_online;
bool relay_command_time(int64_t *now)
{
    if (!trusted_time()) return false;
    *now = time(NULL);
    return true;
}
bool relay_send_text(esp_transport_handle_t ws, const uint8_t *data, size_t size)
{
    return esp_transport_ws_send_raw(ws, WS_TRANSPORT_OPCODES_FIN | WS_TRANSPORT_OPCODES_TEXT,
        (const char *)data, size, 3000) == (int)size;
}

void relay_link_changed(bool online)
{
    __atomic_store_n(&relay_online, online, __ATOMIC_RELEASE);
    diag_event(online ? DIAG_RELAY_UP : DIAG_RELAY_DOWN, online);
    if (online) ESP_LOGI("relay", "authenticated session established");
}

size_t relay_receive(esp_transport_handle_t ws,uint8_t *data,size_t limit,int64_t until)
{
    char *buf = (char *)data;
    size_t used=0;
    bool continuing=false;
    while (esp_timer_get_time()<until && used<limit) {
        int ready=esp_transport_poll_read(ws,100);
        if (ready<0) return 0;
        if (!ready) continue;
        int n=esp_transport_read(ws,buf+used,limit-used,1500);
        if (n<0) return 0;
        if (!n) continue;
        int op=esp_transport_ws_get_read_opcode(ws);
        if (op!=(continuing?WS_TRANSPORT_OPCODES_CONT:WS_TRANSPORT_OPCODES_TEXT)) return 0;
        int frame=esp_transport_ws_get_read_payload_len(ws);
        if (frame<n || frame>limit-used) return 0;
        int received=n;
        while (received<frame && esp_timer_get_time()<until) {
            n=esp_transport_read(ws,buf+used+received,frame-received,1000);
            if (n<=0) return 0;
            received+=n;
        }
        if (received!=frame) return 0;
        used+=frame;
        if (esp_transport_ws_get_fin_flag(ws)) {
            buf[used]=0;
            if (memchr(buf,0,used)) return 0;
            return used;
        }
        continuing=true;
    }
    return 0;
}

static void relay_task(void *args)
{
    int backoff=1; unsigned next=0;
    uint8_t *buf=malloc(FRAME_LIMIT+1);
    if (!buf) {vTaskDelete(NULL);return;}
    for (;;) {
        esp_netif_ip_info_t ip;
        if (!settings_ready() || !trusted_time() || esp_netif_get_ip_info(ethernet,&ip)!=ESP_OK || !ip.ip.addr) {vTaskDelay(pdMS_TO_TICKS(1000));continue;}
        board_settings_t cfg=settings_current();
        unsigned selected=cfg.hosts[1][0]?next++%2:0;
        esp_transport_handle_t tls=esp_transport_ssl_init();
        esp_transport_handle_t ws=tls?esp_transport_ws_init(tls):NULL;
        if (ws) {
            esp_transport_ssl_set_cert_data(tls,unit.ca,strlen(unit.ca));
            esp_transport_ssl_set_client_cert_data(tls,unit.client_cert,strlen(unit.client_cert));
            esp_transport_ssl_set_client_key_data(tls,unit.client_key,strlen(unit.client_key));
            esp_transport_ws_set_path(ws,"/device/v1/connect");
            if (esp_transport_ws_set_subprotocol(ws,"meteor.gateway.v1")==ESP_OK &&
                esp_transport_connect(ws,cfg.hosts[selected],cfg.ports[selected],5000)==0 && ognivo_relay_session(ws,buf,cfg.hosts[selected])) backoff=1;
            esp_transport_close(ws); esp_transport_destroy(ws);
        }
        if (tls) esp_transport_destroy(tls);
        vTaskDelay(pdMS_TO_TICKS(backoff*1000+(esp_random()%500)));
        backoff=backoff>=30?60:backoff*2;
    }
}
void relay_start(void) { ESP_ERROR_CHECK(xTaskCreate(relay_task,"relay",10240,NULL,4,NULL)==pdPASS?ESP_OK:ESP_ERR_NO_MEM); }
