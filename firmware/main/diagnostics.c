#include <stdbool.h>
#include "diagnostics.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#define DEPTH 32
typedef struct {diag_code_t code; bool ok; int64_t ms;} item_t;
static item_t ring[DEPTH];static unsigned count,next;
static portMUX_TYPE mutex=portMUX_INITIALIZER_UNLOCKED;
void diag_event(diag_code_t code,bool success){
    item_t item={code,success,esp_timer_get_time()/1000};
    portENTER_CRITICAL(&mutex);ring[next]=item;next=(next+1)%DEPTH;if(count<DEPTH)count++;portEXIT_CRITICAL(&mutex);
}
cJSON *diag_events(void){
    static const char *codes[]={"boot","ethernet.address","relay.connected","relay.disconnected","config.apply","service.ap","sensor.reply","ota"};
    item_t data[DEPTH];portENTER_CRITICAL(&mutex);unsigned n=count;
    for(unsigned i=0;i<n;i++){data[i]=ring[(next+DEPTH-n+i)%DEPTH];}
    portEXIT_CRITICAL(&mutex);
    cJSON *list=cJSON_CreateArray();
    for(unsigned i=0;i<n;i++){
        cJSON *o=cJSON_CreateObject();cJSON_AddStringToObject(o,"code",codes[data[i].code]);
        cJSON_AddStringToObject(o,"level",data[i].ok?"info":"warning");
        cJSON_AddNumberToObject(o,"monotonic_ms",data[i].ms);cJSON_AddItemToArray(list,o);
    }
    return list;
}
