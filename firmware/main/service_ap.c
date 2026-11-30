#include "bootloader_random.h"
#include "diagnostics.h"
#include "service_ap.h"
#include "identity.h"
#include <string.h>
#include "driver/gpio.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esp_log.h"
#include "lwip/sockets.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#define SERVICE_GPIO 18
static bool opened;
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
            int n=recvfrom(fd,packet,sizeof(packet)-16,0,(struct sockaddr*)&peer,&len);
            if(n<17 || packet[2]&0xf8 || packet[4]!=0 || packet[5]!=1) continue;
            char hostname[128];int pos=12,used=0;
            while(pos<n && packet[pos]){
                unsigned k=packet[pos++];
                if(k>63 || pos+k>=n || used+k+1>=sizeof(hostname)){pos=n;break;}
                if(used) hostname[used++]='.';
                memcpy(hostname+used,packet+pos,k);pos+=k;used+=k;
            }
            hostname[used]=0;
            if(pos+5>n || strcasecmp(hostname,unit.host)!=0) continue;
            bool answer=packet[pos+1]==0 && packet[pos+2]==1 && packet[pos+3]==0 && packet[pos+4]==1;
            pos+=5;packet[2]=0x84;packet[3]=0;packet[6]=0;packet[7]=answer;memset(packet+8,0,4);
            if(answer){const uint8_t record[]={0xc0,0x0c,0,1,0,1,0,0,0,30,0,4,192,168,4,1};memcpy(packet+pos,record,16);pos+=16;}
            sendto(fd,packet,pos,0,(struct sockaddr*)&peer,len);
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
    int samples=0;int64_t deadline=0;
    for(;;){
        if(gpio_get_level(SERVICE_GPIO)==0){if(samples<21)samples++;}else samples=0;
        if(samples==20 && !service_window()){
            bootloader_random_disable();
            if(esp_wifi_start()!=ESP_OK){bootloader_random_enable();continue;}
            __atomic_store_n(&opened,true,__ATOMIC_RELEASE);deadline=esp_timer_get_time()+600000000;
            diag_event(DIAG_AP,true);
        ESP_LOGI("service","AP open for 10 minutes, HTTPS host %s",unit.host);
        }
        if(service_window() && esp_timer_get_time()>=deadline){
            __atomic_store_n(&opened,false,__ATOMIC_RELEASE);ESP_ERROR_CHECK(esp_wifi_stop());bootloader_random_enable();
        }
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}
void service_ap_start(void)
{
    ESP_ERROR_CHECK(xTaskCreate(button,"service",5120,NULL,3,NULL)==pdPASS?ESP_OK:ESP_ERR_NO_MEM);
    ESP_ERROR_CHECK(xTaskCreate(dns,"service-dns",4096,NULL,3,NULL)==pdPASS?ESP_OK:ESP_ERR_NO_MEM);
}
