#include "bootloader_random.h"
#include "diagnostics.h"
#include "service_ap.h"
#include "identity.h"
#include <string.h>
#include "driver/gpio.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "esp_wifi.h"
#include "esp_log.h"
#include "lwip/sockets.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#define SERVICE_GPIO 18
enum { SERVICE_OPEN=1, SERVICE_CLOSE=2 };
extern uint32_t ognivo_service_sample(bool pressed,int64_t now_us);
extern void ognivo_service_started(int64_t now_us);
extern size_t ognivo_service_dns(uint8_t *packet,size_t size,size_t received,const char *host);
static bool opened;
static SemaphoreHandle_t entropy;

bool service_random(unsigned char *out, size_t length)
{
    if (!entropy || xSemaphoreTake(entropy, pdMS_TO_TICKS(1000)) != pdTRUE) return false;
    esp_fill_random(out, length);
    xSemaphoreGive(entropy);
    return true;
}

bool service_window(void){return __atomic_load_n(&opened,__ATOMIC_ACQUIRE);}
static void dns(void *arg)
{
    struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(53),.sin_addr.s_addr=inet_addr("192.168.4.1")};
    for (;;) {
        if (!service_window()){vTaskDelay(pdMS_TO_TICKS(500));continue;}
        int fd=socket(AF_INET,SOCK_DGRAM,0);
        if(fd<0){vTaskDelay(pdMS_TO_TICKS(500));continue;}
        struct timeval t={.tv_sec=1};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t));
        if(bind(fd,(struct sockaddr*)&local,sizeof(local))==0) while(service_window()){
            uint8_t packet[512];struct sockaddr_in peer;socklen_t len=sizeof(peer);
            int n=recvfrom(fd,packet,sizeof(packet),0,(struct sockaddr*)&peer,&len);
            if(n<=0 || !service_window()) continue;
            size_t reply=ognivo_service_dns(packet,sizeof(packet),(size_t)n,unit.host);
            if(reply) sendto(fd,packet,reply,0,(struct sockaddr*)&peer,len);
        }
        close(fd);vTaskDelay(pdMS_TO_TICKS(300));
    }
}
static void button(void *arg)
{
    gpio_config_t pin={.pin_bit_mask=1ULL<<SERVICE_GPIO,.mode=GPIO_MODE_INPUT,.pull_up_en=GPIO_PULLUP_ENABLE};
    ESP_ERROR_CHECK(gpio_config(&pin));
    wifi_init_config_t init=WIFI_INIT_CONFIG_DEFAULT();
    esp_netif_t *ap=esp_netif_create_default_wifi_ap();
    ESP_ERROR_CHECK(ap?ESP_OK:ESP_ERR_NO_MEM);
    xSemaphoreTake(entropy, portMAX_DELAY);
    bootloader_random_disable();
    ESP_ERROR_CHECK(esp_wifi_init(&init));ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
    wifi_config_t cfg={.ap={.channel=1,.authmode=WIFI_AUTH_WPA2_PSK,.max_connection=2}};
    strlcpy((char *)cfg.ap.ssid,unit.serial,sizeof(cfg.ap.ssid));cfg.ap.ssid_len=strlen((char *)cfg.ap.ssid);
    strlcpy((char *)cfg.ap.password,unit.ap_pass,sizeof(cfg.ap.password));ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP,&cfg));
    // Advertise the AP itself as DNS to the installer.
    uint8_t offer=2;
    esp_netif_dhcps_stop(ap);
    esp_netif_dns_info_t dns_info={.ip.type=ESP_IPADDR_TYPE_V4,.ip.u_addr.ip4.addr=inet_addr("192.168.4.1")};
    ESP_ERROR_CHECK(esp_netif_set_dns_info(ap,ESP_NETIF_DNS_MAIN,&dns_info));
    ESP_ERROR_CHECK(esp_netif_dhcps_option(ap,ESP_NETIF_OP_SET,ESP_NETIF_DOMAIN_NAME_SERVER,&offer,sizeof(offer)));
    ESP_ERROR_CHECK(esp_netif_dhcps_start(ap));
    bootloader_random_enable();
    xSemaphoreGive(entropy);
    for(;;){
        switch(ognivo_service_sample(gpio_get_level(SERVICE_GPIO)==0,esp_timer_get_time())){
            case SERVICE_OPEN:
                xSemaphoreTake(entropy, portMAX_DELAY);
                bootloader_random_disable();
                if(esp_wifi_start()!=ESP_OK){
                    bootloader_random_enable();xSemaphoreGive(entropy);break;
                }
                xSemaphoreGive(entropy);
                ognivo_service_started(esp_timer_get_time());
                __atomic_store_n(&opened,true,__ATOMIC_RELEASE);
                diag_event(DIAG_AP,true);
                ESP_LOGI("service","AP open for 10 minutes, HTTPS host %s",unit.host);
                break;
            case SERVICE_CLOSE:
                __atomic_store_n(&opened,false,__ATOMIC_RELEASE);
                xSemaphoreTake(entropy, portMAX_DELAY);
                ESP_ERROR_CHECK(esp_wifi_stop());
                bootloader_random_enable();
                xSemaphoreGive(entropy);
                break;
        }
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}
void service_ap_start(void)
{
    entropy = xSemaphoreCreateMutex();
    ESP_ERROR_CHECK(entropy ? ESP_OK : ESP_ERR_NO_MEM);
    ESP_ERROR_CHECK(xTaskCreate(button,"service",5120,NULL,3,NULL)==pdPASS?ESP_OK:ESP_ERR_NO_MEM);
    ESP_ERROR_CHECK(xTaskCreate(dns,"service-dns",4096,NULL,3,NULL)==pdPASS?ESP_OK:ESP_ERR_NO_MEM);
}
