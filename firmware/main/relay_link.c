#include "ota.h"
#include "spool.h"
#include "channels.h"
#include "commands.h"
#include "diagnostics.h"
#include "identity.h"
#include "ports.h"
#include "settings.h"
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "cJSON.h"
#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_transport_ssl.h"
#include "esp_transport_ws.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define FRAME_LIMIT 16384
extern bool ognivo_wss_envelope(int version, const char *kind, const char *id);
extern bool ognivo_wss_welcome(int version, int selected_version, const char *id, const char *session,
                               const char *reply_to, const char *request);
extern bool ognivo_wss_limits(int heartbeat, int message, int chunk, int ports);
bool relay_online;
static const char *str_field(const cJSON *o,const char *key)
{
    const char *s=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o,key));
    return s?s:"";
}
static int number(const cJSON *o,const char *key)
{
    const cJSON *v=cJSON_GetObjectItemCaseSensitive(o,key);
    if (!cJSON_IsNumber(v) || v->valuedouble < 0 || v->valuedouble > INT_MAX) return -1;
    return v->valuedouble == v->valueint ? v->valueint : -1;
}
static bool send_message(esp_transport_handle_t ws,cJSON *message)
{
    char *s=cJSON_PrintUnformatted(message);
    if (!s) return false;
    size_t n=strlen(s);
    bool ok=n<=FRAME_LIMIT && esp_transport_ws_send_raw(ws,WS_TRANSPORT_OPCODES_FIN|WS_TRANSPORT_OPCODES_TEXT,s,n,3000)==(int)n;
    free(s);
    return ok;
}

static cJSON *receive(esp_transport_handle_t ws,char *buf,int64_t until)
{
    size_t used=0;
    bool continuing=false;
    while (esp_timer_get_time()<until && used<FRAME_LIMIT) {
        int ready=esp_transport_poll_read(ws,100);
        if (ready<0) return NULL;
        if (!ready) continue;
        int n=esp_transport_read(ws,buf+used,FRAME_LIMIT-used,1500);
        if (n<0) return NULL;
        if (!n) continue;
        int op=esp_transport_ws_get_read_opcode(ws);
        if (op!=(continuing?WS_TRANSPORT_OPCODES_CONT:WS_TRANSPORT_OPCODES_TEXT)) return NULL;
        int frame=esp_transport_ws_get_read_payload_len(ws);
        if (frame<n || frame>FRAME_LIMIT-used) return NULL;
        int received=n;
        while (received<frame && esp_timer_get_time()<until) {
            n=esp_transport_read(ws,buf+used+received,frame-received,1000);
            if (n<=0) return NULL;
            received+=n;
        }
        if (received!=frame) return NULL;
        used+=frame;
        if (esp_transport_ws_get_fin_flag(ws)) {
            buf[used]=0;
            if (memchr(buf,0,used)) return NULL;
            return cJSON_ParseWithLengthOpts(buf,used+1,NULL,true);
        }
        continuing=true;
    }
    return NULL;
}

static cJSON *envelope(const char *type,const char *id,const char *session)
{
    cJSON *o=cJSON_CreateObject();
    cJSON_AddNumberToObject(o,"v",1); cJSON_AddStringToObject(o,"type",type); cJSON_AddStringToObject(o,"id",id);
    if (session) cJSON_AddStringToObject(o,"session_id",session);
    return o;
}
static bool session(esp_transport_handle_t ws,char *buf)
{
    char request[37],sid[37]; uuid_v4(request);
    cJSON *msg=envelope("hello",request,NULL);
    cJSON *b=cJSON_AddObjectToObject(msg,"body");
    cJSON_AddStringToObject(b,"device_id",unit.id); cJSON_AddStringToObject(b,"serial",unit.serial);
    cJSON_AddStringToObject(b,"model","ognivo-puls-g1"); cJSON_AddStringToObject(b,"hw_revision","bench-1");
    const esp_app_desc_t *app=esp_app_get_description();
    char build[17]; for (int i=0;i<8;i++) snprintf(build+2*i,3,"%02x",app->app_elf_sha256[i]);
    cJSON_AddStringToObject(b,"fw_version",app->version); cJSON_AddStringToObject(b,"build_id",build);
    cJSON_AddStringToObject(b,"boot_id",boot_id); cJSON_AddStringToObject(b,"uplink","ethernet");
    uint32_t config_epoch=settings_epoch();
    cJSON_AddNumberToObject(b,"config_revision",settings_current().revision);
    const int v[]={1}; const char *ports[]={"rs232","rs485"}; const char *caps[]={"status","web_config","signed_ota","remote_config","raw","exchange","modbus_gateway","telemetry"};
    cJSON_AddItemToObject(b,"supported_versions",cJSON_CreateIntArray(v,1));
    cJSON_AddItemToObject(b,"ports",cJSON_CreateStringArray(ports,2));
    cJSON_AddItemToObject(b,"capabilities",cJSON_CreateStringArray(caps,8));
    bool ok=send_message(ws,msg); cJSON_Delete(msg);
    if (!ok) return false;
    msg=receive(ws,buf,esp_timer_get_time()+5000000);
    b=cJSON_GetObjectItemCaseSensitive(msg,"body");
    int heartbeat=number(b,"heartbeat_interval_s");
    int message_limit=number(b,"max_message_bytes");
    int chunk_limit=number(b,"max_data_chunk_bytes");
    int port_limit=number(b,"max_open_channels");
    bool telemetry=cJSON_IsTrue(cJSON_GetObjectItem(b,"telemetry"));char batch_id[37]={0};
    ok = !strcmp(str_field(msg, "type"), "welcome")
        && ognivo_wss_welcome(number(msg, "v"), number(b, "selected_version"), str_field(msg, "id"),
                              str_field(msg, "session_id"), str_field(msg, "reply_to"), request)
        && ognivo_wss_limits(heartbeat, message_limit, chunk_limit, port_limit);
    if (ok) strlcpy(sid,str_field(msg,"session_id"),sizeof(sid));
    cJSON_Delete(msg); if (!ok) return false;
    ognivo_channels_t *channels=ognivo_channels_new(port_limit,chunk_limit);
    __atomic_store_n(&relay_online,true,__ATOMIC_RELEASE);
    diag_event(DIAG_RELAY_UP,true);
        ESP_LOGI("relay","authenticated session established");
    int64_t next=0,last_ack=esp_timer_get_time();
    char heartbeat_requests[3][37]={0};unsigned count=0;
    while(ok && config_epoch==settings_epoch()){
        int64_t now=esp_timer_get_time();ognivo_channels_expire(channels);
        if(now-last_ack>(int64_t)heartbeat*3000000)break;
        if(now>=next){
            char *current=heartbeat_requests[count++%3];uuid_v4(current);
            msg=envelope("heartbeat",current,sid);b=cJSON_AddObjectToObject(msg,"body");
            cJSON_AddStringToObject(b,"boot_id",boot_id);cJSON_AddNumberToObject(b,"uptime_ms",now/1000);
            cJSON *update=ota_lookup(NULL);if(update)cJSON_AddItemToObject(b,"firmware_job",update);
            cJSON_AddItemToObject(b,"status",device_status());cJSON_AddItemToObject(b,"config",device_config());
            ok=send_message(ws,msg);cJSON_Delete(msg);if(!ok)break;
            if(telemetry){
                cJSON *batch=spool_batch();
                if(batch){uuid_v4(batch_id);cJSON *packet=envelope("telemetry.batch",batch_id,sid);
                    cJSON_AddItemToObject(packet,"body",batch);ok=send_message(ws,packet);cJSON_Delete(packet);if(!ok)break;
                }
            }
            next=now+(int64_t)heartbeat*1000000;
        }
        for(int p=1;p<=2&&ok;p++){
            cJSON *chunk=channel_sample(channels,p);if(!chunk)continue;char mid[37];uuid_v4(mid);
            cJSON *packet=envelope("serial.data",mid,sid);cJSON_AddItemToObject(packet,"body",chunk);
            ok=send_message(ws,packet);cJSON_Delete(packet);
        }
        if(!ok)break;
        int ready=esp_transport_poll_read(ws,10);if(ready<0)break;if(!ready)continue;
        cJSON *command=receive(ws,buf,now+3000000);
        if(strcmp(str_field(command,"session_id"),sid) ||
           !ognivo_wss_envelope(number(command,"v"),str_field(command,"type"),str_field(command,"id"))){
            cJSON_Delete(command);break;
        }
        const char *kind=str_field(command,"type");
        if(!strcmp(kind,"telemetry.ack")){
            if(batch_id[0]&&!strcmp(str_field(command,"reply_to"),batch_id)){
                spool_ack(cJSON_GetObjectItem(cJSON_GetObjectItem(command,"body"),"record_ids"));batch_id[0]=0;
            }
        }else if(!strcmp(kind,"status")){
            const char *reply_to=str_field(command,"reply_to");
            for(int i=0;i<3;i++)if(heartbeat_requests[i][0]&&!strcmp(heartbeat_requests[i],reply_to)){
                last_ack=esp_timer_get_time();heartbeat_requests[i][0]=0;break;
            }
        }else{
            const char *response_type="job.result";cJSON *body;
            if(!strncmp(kind,"serial.",7))body=channel_command(channels,command,&response_type);
            else body=run_remote_job(command);
            char rid[37];uuid_v4(rid);cJSON *reply=envelope(response_type,rid,sid);
            cJSON_AddStringToObject(reply,"reply_to",str_field(command,"id"));cJSON_AddItemToObject(reply,"body",body);
            ok=send_message(ws,reply);cJSON_Delete(reply);
        }
        cJSON_Delete(command);
    }
    ognivo_channels_free(channels);
    diag_event(DIAG_RELAY_DOWN,false);
        __atomic_store_n(&relay_online,false,__ATOMIC_RELEASE);
    return true;
}
static void relay_task(void *args)
{
    int backoff=1; unsigned next=0;
    char *buf=malloc(FRAME_LIMIT+1);
    if (!buf) {vTaskDelete(NULL);return;}
    for (;;) {
        esp_netif_ip_info_t ip;
        if (!trusted_time() || esp_netif_get_ip_info(ethernet,&ip)!=ESP_OK || !ip.ip.addr) {vTaskDelay(pdMS_TO_TICKS(1000));continue;}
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
                esp_transport_connect(ws,cfg.hosts[selected],cfg.ports[selected],5000)==0 && session(ws,buf)) backoff=1;
            esp_transport_close(ws); esp_transport_destroy(ws);
        }
        if (tls) esp_transport_destroy(tls);
        vTaskDelay(pdMS_TO_TICKS(backoff*1000+(esp_random()%500)));
        backoff=backoff>=30?60:backoff*2;
    }
}
void relay_start(void) { ESP_ERROR_CHECK(xTaskCreate(relay_task,"relay",10240,NULL,4,NULL)==pdPASS?ESP_OK:ESP_ERR_NO_MEM); }
