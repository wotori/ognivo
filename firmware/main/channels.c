#include "ports.h"
#include "channels.h"
#include "settings.h"
#include "identity.h"
#include <string.h>
#include "driver/uart.h"
#include "esp_timer.h"
#include "mbedtls/base64.h"
typedef struct{char id[37];int64_t end;uint32_t seq;} channel_t;
static channel_t channels[3];
extern int bus_rtu(int,const uint8_t*,size_t,uint8_t*,size_t);
extern bool ognivo_allowed_read(const uint8_t*,size_t);
static const char *str(const cJSON *o,const char *k){const char *s=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o,k));return s?s:"";}
void channels_expire(bool all){
    int64_t now=esp_timer_get_time();
    for(int p=1;p<=2;p++)if(channels[p].end && (all||now>=channels[p].end)){memset(&channels[p],0,sizeof(channels[p]));port_release(p);}
}
static cJSON *err(const char **type,const char *reason){*type="error";cJSON *o=cJSON_CreateObject();cJSON_AddStringToObject(o,"code",reason);return o;}
cJSON *channel_command(const cJSON *msg,const char **type){
    const cJSON *b=cJSON_GetObjectItem(msg,"body");const char *id=str(b,"channel_id"),*cmd=str(msg,"type");
    if(!valid_uuid(id))return err(type,"invalid_channel");
    channels_expire(false);
    int p=0;for(int i=1;i<=2;i++)if(channels[i].end&&!strcmp(id,channels[i].id))p=i;
    if(!strcmp(cmd,"serial.open")){
        if(p)return err(type,"busy");
        const char *port=str(b,"port_id");p=!strcmp(port,"rs232")?1:!strcmp(port,"rs485")?2:0;
        double lease=cJSON_GetNumberValue(cJSON_GetObjectItem(b,"lease_ms"));
        if(!p||!settings_current().uart[p-1].enabled||strcmp(str(b,"mode"),"exchange")||!(lease>=100&&lease<=60000)||!port_claim(p,50))return err(type,"busy");
        uart_flush_input(p);strlcpy(channels[p].id,id,sizeof(channels[p].id));channels[p].end=esp_timer_get_time()+(int64_t)lease*1000;channels[p].seq=0;
        *type="serial.opened";
    }else if(!p)return err(type,"expired");
    else if(!strcmp(cmd,"serial.close")){
        memset(&channels[p],0,sizeof(channels[p]));port_release(p);*type="serial.closed";
    }else if(!strcmp(cmd,"serial.exchange")){
        if(cJSON_GetNumberValue(cJSON_GetObjectItem(b,"seq"))!=channels[p].seq){memset(&channels[p],0,sizeof(channels[p]));port_release(p);return err(type,"sequence");}
        channels[p].seq++;
        uint8_t data[256],reply[256],b64[345];size_t n=0,encoded=0;
        const char *s=str(b,"data_b64"),*profile=str(b,"profile_id");int got=-1;
        if(strlen(s)>344 || mbedtls_base64_decode(data,sizeof(data),&n,(const unsigned char*)s,strlen(s)) || !n)return err(type,"invalid_data");
        if(p==2 && !strcmp(profile,"modbus.read") && ognivo_allowed_read(data,n))got=bus_rtu(2,data,n,reply,sizeof(reply));
        else if(p==1 && !strcmp(profile,"rs232.idle")){
            if(port_write(1,data,n)==(int)n){
                got=port_read(1,reply,1,500);
                while(got>0 && got<sizeof(reply)){int k=port_read(1,reply+got,1,30);if(k<=0)break;got+=k;}
            }
        }else return err(type,"profile_denied");
        cJSON *o=cJSON_CreateObject();cJSON_AddStringToObject(o,"channel_id",id);
        if(got>0 && !mbedtls_base64_encode(b64,sizeof(b64),&encoded,reply,got)){
            b64[encoded]=0;cJSON_AddStringToObject(o,"data_b64",(char*)b64);cJSON_AddStringToObject(o,"status","ok");
        }else cJSON_AddStringToObject(o,"status","unknown_outcome");
        *type="serial.result";return o;
    }else return err(type,"unsupported");
    cJSON *o=cJSON_CreateObject();cJSON_AddStringToObject(o,"channel_id",id);return o;
}
