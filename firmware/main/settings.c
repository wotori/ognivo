#include "diagnostics.h"
#include "settings.h"
#include "identity.h"
#include "ports.h"
#include <stdlib.h>
#include <string.h>
#include "driver/uart.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs_flash.h"

extern int ognivo_settings(const char*,const char*,uint32_t,const void*,size_t,char*,size_t);
static SemaphoreHandle_t actions;
static portMUX_TYPE mux=portMUX_INITIALIZER_UNLOCKED;
static board_settings_t active,candidate;
static bool queued,active_valid;
static uint32_t epoch;
static int64_t apply_at,expires;
const char *settings_default_host(void){return unit.relay_host;}
uint16_t settings_default_port(void){return (uint16_t)atoi(unit.relay_port);}
int settings_read(uint8_t *buf,size_t cap)
{
    nvs_handle_t h;
    esp_err_t err=nvs_open_from_partition("runtime","settings",NVS_READONLY,&h);
    if (err==ESP_ERR_NVS_NOT_FOUND) return 0;
    if (err!=ESP_OK) return -1;
    size_t n=cap; err=nvs_get_blob(h,"snapshot",buf,&n);nvs_close(h);
    if (err==ESP_ERR_NVS_NOT_FOUND) return 0;
    return err==ESP_OK?(int)n:-1;
}
int settings_store(const uint8_t *buf,size_t len)
{
    nvs_handle_t h;
    if (nvs_open_from_partition("runtime","settings",NVS_READWRITE,&h)!=ESP_OK) return -1;
    bool ok=nvs_set_blob(h,"snapshot",buf,len)==ESP_OK && nvs_commit(h)==ESP_OK;
    nvs_close(h);return ok?0:-1;
}
// Rust calls this while the actions mutex is held.
void settings_queue(const board_settings_t *value,int trial)
{
    candidate=*value; queued=true; apply_at=esp_timer_get_time()+400000;
    expires=trial?esp_timer_get_time()+90000000:0;
}
board_settings_t settings_current(void){
    portENTER_CRITICAL(&mux);board_settings_t result=active;portEXIT_CRITICAL(&mux);return result;
}
bool settings_ready(void){return __atomic_load_n(&active_valid,__ATOMIC_ACQUIRE);}
uint32_t settings_epoch(void){return __atomic_load_n(&epoch,__ATOMIC_ACQUIRE);}

static esp_err_t setup_network(const board_settings_t *s)
{
    esp_netif_dhcp_status_t dhcp;
    esp_err_t err=esp_netif_dhcpc_get_status(ethernet,&dhcp);
    if (err!=ESP_OK) return err;
    if (s->dhcp) {
        if (dhcp!=ESP_NETIF_DHCP_STARTED) return esp_netif_dhcpc_start(ethernet);
        return ESP_OK;
    }
    if (dhcp!=ESP_NETIF_DHCP_STOPPED && (err=esp_netif_dhcpc_stop(ethernet))!=ESP_OK) return err;
    esp_netif_ip_info_t info={.ip.addr=s->address,.netmask.addr=s->mask,.gw.addr=s->gateway};
    if ((err=esp_netif_set_ip_info(ethernet,&info))!=ESP_OK) return err;
    for(int i=0;i<2;i++){
        esp_netif_dns_info_t dns={.ip.type=ESP_IPADDR_TYPE_V4,.ip.u_addr.ip4.addr=s->dns[i]};
        if ((err=esp_netif_set_dns_info(ethernet,i?ESP_NETIF_DNS_BACKUP:ESP_NETIF_DNS_MAIN,&dns))!=ESP_OK) return err;
    }
    return ESP_OK;
}
static bool apply(void)
{
    if (!port_claim(1,50)) return false;
    if (!port_claim(2,50)){port_release(1);return false;}
    const board_settings_t before=settings_current();
    bool ok=true;
    for(int i=0;i<2;i++){
        const uart_setting_t *u=&candidate.uart[i];
        if (uart_set_baudrate(i+1,u->baud)!=ESP_OK || uart_set_word_length(i+1,u->data==7?UART_DATA_7_BITS:UART_DATA_8_BITS)!=ESP_OK ||
          uart_set_parity(i+1,u->parity==0?UART_PARITY_DISABLE:u->parity==1?UART_PARITY_ODD:UART_PARITY_EVEN)!=ESP_OK ||
          uart_set_stop_bits(i+1,u->stop==1?UART_STOP_BITS_1:UART_STOP_BITS_2)!=ESP_OK) ok=false;
    }
    if (ok && (!settings_ready() || before.dhcp!=candidate.dhcp || before.address!=candidate.address ||
        before.mask!=candidate.mask || before.gateway!=candidate.gateway || memcmp(before.dns,candidate.dns,sizeof(before.dns))!=0))
        ok=setup_network(&candidate)==ESP_OK;
    if (ok) {
        portENTER_CRITICAL(&mux);active=candidate;portEXIT_CRITICAL(&mux);
        __atomic_store_n(&active_valid,true,__ATOMIC_RELEASE);__atomic_add_fetch(&epoch,1,__ATOMIC_RELEASE);
        diag_event(DIAG_TRIAL,true);
        queued=false;
    }
    port_release(2);port_release(1);return ok;
}
int settings_action(const char *op,const char *id,uint32_t base,const void *body,size_t n,char *out,size_t cap)
{
    if (!actions || xSemaphoreTake(actions,pdMS_TO_TICKS(1000))!=pdTRUE) return 503;
    int status;
    if (!strcmp(op,"confirm") && (queued || (expires && esp_timer_get_time()>=expires))) {
        strlcpy(out,"{\"code\":\"candidate_unavailable\",\"title\":\"candidate unavailable\",\"status\":409}",cap);
        status=409;
    } else status=ognivo_settings(op,id,base,body,n,out,cap);
    xSemaphoreGive(actions);return status;
}
static void watch(void *arg)
{
    for (;;) {
        if (xSemaphoreTake(actions,pdMS_TO_TICKS(50))==pdTRUE) {
            const int64_t now=esp_timer_get_time();
            if (expires && now>=expires) {
                char reply[384];
                if (ognivo_settings("expire","",0,NULL,0,reply,sizeof(reply))!=200) ESP_LOGE("config","rollback storage failure");
            }
            if (queued && now>=apply_at) apply();
            xSemaphoreGive(actions);
        }
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}
bool settings_init(void)
{
    if (nvs_flash_init_partition("runtime")!=ESP_OK) return false;
    actions=xSemaphoreCreateMutex();
    char result[128];
    if (!actions || settings_action("boot","",0,NULL,0,result,sizeof(result))!=200 || !apply()) return false;
    return xTaskCreate(watch,"cfg-watch",8192,NULL,4,NULL)==pdPASS;
}

bool settings_permit(uint8_t unit_id,uint8_t function,uint16_t first,uint16_t last){
    if(!settings_ready()||unit_id==0||unit_id>247||function>16)return false;
    board_settings_t s=settings_current();
    if(!(s.units[unit_id/8]&(1U<<(unit_id%8))))return false;
    if(function>=1 && function<=4)return true;
    if(!(s.writes&(1U<<function)))return false;
    for(int i=0;i<16;i++)if(s.ranges[i].unit==unit_id && first>=s.ranges[i].first && last<=s.ranges[i].last)return true;
    return false;
}
