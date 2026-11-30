#include "spool.h"
#include "identity.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#define SLOTS 96
typedef struct {int64_t monotonic,utc;int16_t temperature;uint16_t humidity;int8_t quality;} sample_t;
typedef struct {uint32_t schema;char id[37],boot[37];sample_t value;} stored_t;
_Static_assert(sizeof(stored_t)==104,"telemetry NVS record must retain its layout");
extern bool ognivo_spool_store(size_t slot,const stored_t *record);
extern int ognivo_spool_slot(bool urgent);
extern size_t ognivo_spool_offer(stored_t *out,size_t max);
extern int ognivo_spool_ack_slot(const char *id);
extern void ognivo_spool_erased(size_t slot);
static uint32_t dropped;
static QueueHandle_t incoming;
static SemaphoreHandle_t mutex;
static nvs_handle_t handle;
static void key_for(unsigned i,char k[8]){snprintf(k,8,"r%03u",i);}
uint32_t spool_dropped(void){return __atomic_load_n(&dropped,__ATOMIC_RELAXED);}
static void lose(void){__atomic_add_fetch(&dropped,1,__ATOMIC_RELAXED);}
static void writer(void *arg){
    sample_t s;
    for(;;){
        if(xQueueReceive(incoming,&s,portMAX_DELAY)!=pdTRUE)continue;
        xSemaphoreTake(mutex,portMAX_DELAY);
        int slot=ognivo_spool_slot(s.quality!=0);
        if(slot>=0){
            stored_t item={.schema=1,.value=s};uuid_v4(item.id);strlcpy(item.boot,boot_id,sizeof(item.boot));
            char key[8];key_for(slot,key);
            if(nvs_set_blob(handle,key,&item,sizeof(item))!=ESP_OK||nvs_commit(handle)!=ESP_OK
                ||!ognivo_spool_store(slot,&item)) lose();
        }else lose();
        xSemaphoreGive(mutex);
    }
}
void spool_sample(int status,int16_t temp,uint16_t rh){
    sample_t s={.monotonic=esp_timer_get_time()/1000,.utc=trusted_time()?time(NULL):0,.temperature=temp,.humidity=rh,.quality=status?1:0};
    if(!incoming||xQueueSend(incoming,&s,0)!=pdTRUE)lose();
}
void spool_start(void){
    if(nvs_flash_init_partition("spool")!=ESP_OK||nvs_open_from_partition("spool","sensor",NVS_READWRITE,&handle)!=ESP_OK)return;
    mutex=xSemaphoreCreateMutex();incoming=xQueueCreate(8,sizeof(sample_t));
    ESP_ERROR_CHECK(mutex&&incoming?ESP_OK:ESP_ERR_NO_MEM);
    for(unsigned i=0;i<SLOTS;i++){
        char k[8];key_for(i,k);stored_t item;size_t n=sizeof(item);
        esp_err_t e=nvs_get_blob(handle,k,&item,&n);if(e==ESP_ERR_NVS_NOT_FOUND)continue;
        if(e!=ESP_OK||n!=sizeof(item)||!ognivo_spool_store(i,&item))lose();
    }
    ESP_ERROR_CHECK(xTaskCreate(writer,"telemetry",4096,NULL,3,NULL)==pdPASS?ESP_OK:ESP_ERR_NO_MEM);
}
size_t spool_copy_offer(void *out, size_t capacity)
{
    if (!mutex || xSemaphoreTake(mutex, pdMS_TO_TICKS(100)) != pdTRUE) return 0;
    const size_t count = ognivo_spool_offer(out, capacity);
    xSemaphoreGive(mutex);
    return count;
}

void spool_ack(const char *id)
{
    if (!mutex || xSemaphoreTake(mutex, pdMS_TO_TICKS(100)) != pdTRUE) return;
    const int slot = ognivo_spool_ack_slot(id);
    if (slot >= 0) {
        char key[8];
        key_for(slot, key);
        const esp_err_t erased = nvs_erase_key(handle, key);
        if ((erased == ESP_OK || erased == ESP_ERR_NVS_NOT_FOUND) && nvs_commit(handle) == ESP_OK)
            ognivo_spool_erased(slot);
    }
    xSemaphoreGive(mutex);
}
