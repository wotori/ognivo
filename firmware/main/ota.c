#include "ota.h"
#include "diagnostics.h"
#include "identity.h"
#include "manifest.h"
#include "ports.h"
#include "settings.h"
#include "web_api.h"
#include <string.h>
#include <stdlib.h>
#include "esp_http_client.h"
#include "freertos/semphr.h"
#include "driver/uart.h"
#include "esp_app_desc.h"
#include "esp_ota_ops.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/sha256.h"
#include "nvs.h"

typedef uint32_t state_t;
enum {WAITING=1,RECEIVING,STAGED,REBOOTING,SUCCEEDED,FAILED,ROLLED_BACK};
enum {BOOT_NONE,BOOT_RETRY,BOOT_CONFIRM,BOOT_REJECT,BOOT_SUCCESS,BOOT_ROLLBACK};
extern bool ognivo_ota_replace(uint32_t state);
extern bool ognivo_ota_transition(uint32_t state,uint32_t next);
extern const char *ognivo_ota_state_name(uint32_t state);
extern uint32_t ognivo_ota_boot(uint32_t state,bool pending,bool matching,bool ready);
typedef struct {uint32_t format;char id[37];uint8_t manifest_hash[32];manifest_t manifest;state_t state;
    uint32_t offset;char reason[40];} record_t;
_Static_assert(sizeof(record_t)==196,"OTA NVS record must retain its layout");
static record_t job;
static SemaphoreHandle_t writers;
static portMUX_TYPE published_lock=portMUX_INITIALIZER_UNLOCKED;
static record_t published;
static uint32_t progress;
static void publish(void){portENTER_CRITICAL(&published_lock);published=job;portEXIT_CRITICAL(&published_lock);}

static bool persist(const record_t *next){
    nvs_handle_t h;if(nvs_open_from_partition("runtime","ota",NVS_READWRITE,&h)!=ESP_OK)return false;
    bool ok=nvs_set_blob(h,"record",next,sizeof(*next))==ESP_OK&&nvs_commit(h)==ESP_OK;nvs_close(h);
    if(ok){job=*next;publish();}
    return ok;
}
static bool transition(state_t state,const char *why){
    if(!ognivo_ota_transition(job.state,state))return false;
    record_t next=job;next.state=state;strlcpy(next.reason,why,sizeof(next.reason));return persist(&next);
}
static cJSON *record_json(record_t rec){
    cJSON *o=cJSON_CreateObject();cJSON_AddStringToObject(o,"job_id",rec.id);cJSON_AddStringToObject(o,"kind","firmware_update");
    cJSON_AddStringToObject(o,"state",ognivo_ota_state_name(rec.state));if(rec.reason[0])cJSON_AddStringToObject(o,"reason",rec.reason);
    if(rec.state==RECEIVING)cJSON_AddNumberToObject(o,"progress_percent",__atomic_load_n(&progress,__ATOMIC_RELAXED));
    if(rec.state==STAGED||rec.state==SUCCEEDED)cJSON_AddNumberToObject(o,"progress_percent",100);
    cJSON_AddStringToObject(o,"active_slot",esp_ota_get_running_partition()->label);
    if(rec.state==SUCCEEDED)cJSON_AddStringToObject(o,"applied_version",esp_app_get_description()->version);
    return o;
}
static record_t current(void){portENTER_CRITICAL(&published_lock);record_t rec=published;portEXIT_CRITICAL(&published_lock);return rec;}
static cJSON *summary(void){return record_json(current());}
cJSON *ota_lookup(const char *id){record_t rec=current();return rec.format==1&&(!id||!strcmp(id,rec.id))?record_json(rec):NULL;}
static int prepare(const char *key,const char *jws,const char *release){
    record_t next={.format=1,.state=WAITING};const esp_partition_t *slot=esp_ota_get_next_update_partition(NULL);
    bool ok=slot&&jws&&manifest_verify(jws,unit.release_pub,release,&next.manifest)&&next.manifest.size<=slot->size&&
        next.manifest.epoch>=esp_app_get_description()->secure_version&&mbedtls_sha256((const unsigned char*)jws,strlen(jws),next.manifest_hash,0)==0;
    if(!ok)return 422;
    if(job.format && !strcmp(key,job.id))return memcmp(job.manifest_hash,next.manifest_hash,32)?409:202;
    if(!ognivo_ota_replace(job.state))return 409;
    strlcpy(next.id,key,sizeof(next.id));next.offset=slot->address;
    return persist(&next)?202:503;
}
static esp_err_t create(httpd_req_t *r){
    char key[40];if(!api_header(r,"Idempotency-Key",key,sizeof(key))||!valid_uuid(key))return api_error(r,400,"invalid_idempotency_key");
    cJSON *body=api_body(r,8300);const char *jws=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(body,"manifest_jws"));
    int code=prepare(key,jws,NULL);cJSON_Delete(body);
    return code==202?api_json(r,code,summary()):api_error(r,code,"manifest_rejected");
}
typedef int (*read_chunk_t)(void *,char *,size_t);
static int stage(size_t size,read_chunk_t read_chunk,void *source){
    const esp_partition_t *slot=esp_ota_get_next_update_partition(NULL);
    if(!slot||slot->address!=job.offset||size!=job.manifest.size)return 422;
    if(job.state!=WAITING&&job.state!=STAGED)return 409;
    if(!port_claim_maintenance(200))return 409;
    __atomic_store_n(&progress,0,__ATOMIC_RELAXED);
    bool replay=job.state==STAGED;
    bool ok=replay||transition(RECEIVING,"");esp_ota_handle_t handle=0;
    if(ok&&!replay)ok=esp_ota_begin(slot,job.manifest.size,&handle)==ESP_OK;
    mbedtls_sha256_context sha;mbedtls_sha256_init(&sha);ok=ok&&mbedtls_sha256_starts(&sha,0)==0;
    uint8_t buf[2048],digest[32];size_t done=0;int64_t deadline=esp_timer_get_time()+180000000;
    while(ok&&done<size&&esp_timer_get_time()<deadline){
        size_t chunk=size-done;if(chunk>sizeof(buf))chunk=sizeof(buf);
        int n=read_chunk(source,(char*)buf,chunk);if(n<=0 || (size_t)n>chunk){ok=false;break;}
        ok=(replay||esp_ota_write(handle,buf,n)==ESP_OK)&&mbedtls_sha256_update(&sha,buf,n)==0;done+=n;__atomic_store_n(&progress,100*done/size,__ATOMIC_RELAXED);
    }
    ok=ok&&done==size&&mbedtls_sha256_finish(&sha,digest)==0&&!memcmp(job.manifest.sha,digest,32);
    mbedtls_sha256_free(&sha);
    if(handle){if(ok)ok=esp_ota_end(handle)==ESP_OK;else esp_ota_abort(handle);}
    esp_app_desc_t app;
    ok=ok&&esp_ota_get_partition_description(slot,&app)==ESP_OK&&
        strncmp(app.project_name,"ognivo-puls-g1",sizeof(app.project_name))==0&&
        strncmp(app.version,job.manifest.version,sizeof(app.version))==0&&app.secure_version==job.manifest.epoch;
    if(!replay&&!transition(ok?STAGED:WAITING,ok?"":"image_rejected"))ok=false;
    port_release_maintenance();diag_event(DIAG_OTA,ok);
    return ok?200:422;
}
static int read_browser(void *r,char *buf,size_t n){return httpd_req_recv(r,buf,n);}
static esp_err_t upload(httpd_req_t *r){
    int code=stage(r->content_len,read_browser,r);
    return code==200?api_json(r,200,summary()):api_error(r,code,"image_rejected");
}
static void reboot_task(void *ctx){vTaskDelay(pdMS_TO_TICKS(800));esp_restart();}
static int select_boot(void){
    const esp_partition_t *slot=esp_ota_get_next_update_partition(NULL);
    if(job.state==REBOOTING||job.state==SUCCEEDED)return 202;
    if(job.state!=STAGED||!slot||slot->address!=job.offset)return 409;
    if(!transition(REBOOTING,""))return 503;
    if(esp_ota_set_boot_partition(slot)!=ESP_OK){transition(FAILED,"boot_selection");return 422;}
    if(xTaskCreate(reboot_task,"ota-reboot",2048,NULL,4,NULL)!=pdPASS)esp_restart();
    return 202;
}
static esp_err_t activate(httpd_req_t *r){
    char key[40];if(!api_header(r,"Idempotency-Key",key,sizeof(key))||!valid_uuid(key))return api_error(r,400,"invalid_idempotency_key");
    int code=select_boot();return code==202?api_json(r,code,summary()):api_error(r,code,"not_activated");
}
static esp_err_t local_route(httpd_req_t *r){
    const char *base="/api/v1/firmware/jobs";size_t n=strlen(base);
    if(r->method==HTTP_POST&&!strcmp(r->uri,base))return create(r);
    const char *tail=r->uri+n;
    if(*tail!='/'||strlen(++tail)<37||job.format!=1||strncmp(tail,job.id,36))return api_error(r,404,"unknown_job");
    if(r->method==HTTP_PUT&&!strcmp(tail+36,"/image"))return upload(r);
    if(r->method==HTTP_POST&&!strcmp(tail+36,"/activate"))return activate(r);
    return api_error(r,404,"not_found");
}
esp_err_t ota_route(httpd_req_t *r){
    if(!writers||xSemaphoreTake(writers,0)!=pdTRUE)return api_error(r,409,"updater_busy");
    esp_err_t e=local_route(r);xSemaphoreGive(writers);return e;
}
typedef struct{char id[37],host[128],release[129],bearer[37];uint16_t port;} download_t;
static int read_network(void *client,char *buf,size_t n){return esp_http_client_read(client,buf,n);}
static void download_image(void *ctx){
    download_t *d=ctx;
    if(xSemaphoreTake(writers,pdMS_TO_TICKS(1000))==pdTRUE){
        if(!strcmp(d->id,job.id) && job.state==WAITING){
            char url[360],auth[48];snprintf(url,sizeof(url),"https://%s:%u/device/v1/releases/%s/image",d->host,d->port,d->release);
            snprintf(auth,sizeof(auth),"Bearer %s",d->bearer);
            esp_http_client_config_t cfg={.url=url,.cert_pem=unit.ca,.timeout_ms=5000,.disable_auto_redirect=true,.transport_type=HTTP_TRANSPORT_OVER_SSL};
            esp_http_client_handle_t client=esp_http_client_init(&cfg);
            bool ok=client && esp_http_client_set_header(client,"Authorization",auth)==ESP_OK && esp_http_client_open(client,0)==ESP_OK;
            int64_t len=ok?esp_http_client_fetch_headers(client):-1;
            ok=ok && esp_http_client_get_status_code(client)==200 && len==job.manifest.size && stage(len,read_network,client)==200;
            if(client){esp_http_client_close(client);esp_http_client_cleanup(client);}
            if(ok)select_boot();else transition(FAILED,"release_download");
        }
        xSemaphoreGive(writers);
    }
    free(d);vTaskDelete(NULL);
}
cJSON *ota_download(const char *id,const cJSON *body,const char *relay_host){
    const char *jws=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(body,"manifest_jws"));
    const char *release=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(body,"release_id"));
    const char *token=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(body,"download_token"));
    double port=cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(body,"https_port"));
    if(!release||!*release||strlen(release)>128||strspn(release,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")!=strlen(release)||
        !strcmp(release,".")||!strcmp(release,"..")||!valid_uuid(token)||!(port>=1&&port<=65535)||port!=(uint16_t)port||!writers)return NULL;
    if(xSemaphoreTake(writers,0)!=pdTRUE)return NULL;
    int code=prepare(id,jws,release);
    bool ok=code==202;
    if(ok&&job.state==WAITING){
        download_t *d=calloc(1,sizeof(*d));ok=d!=NULL;
        if(d){strlcpy(d->id,id,sizeof(d->id));strlcpy(d->host,relay_host,sizeof(d->host));strlcpy(d->release,release,sizeof(d->release));strlcpy(d->bearer,token,sizeof(d->bearer));d->port=port;
            if(xTaskCreate(download_image,"ota-download",10240,d,4,NULL)!=pdPASS){ok=false;free(d);}
        }
    }
    cJSON *result=ok?summary():NULL;xSemaphoreGive(writers);return result;
}
void ota_boot_health(void){
    writers=xSemaphoreCreateMutex();ESP_ERROR_CHECK(writers?ESP_OK:ESP_ERR_NO_MEM);
    nvs_handle_t h;size_t len=sizeof(job);
    if(nvs_open_from_partition("runtime","ota",NVS_READONLY,&h)==ESP_OK){
        if(nvs_get_blob(h,"record",&job,&len)!=ESP_OK||len!=sizeof(job)||job.format!=1||job.state<WAITING||job.state>ROLLED_BACK||job.id[36]!=0)memset(&job,0,sizeof(job));
        nvs_close(h);
    }
    publish();
    const esp_partition_t *running=esp_ota_get_running_partition();
    const esp_app_desc_t *app=esp_app_get_description();
    esp_ota_img_states_t state;
    bool pending=esp_ota_get_state_partition(running,&state)==ESP_OK&&state==ESP_OTA_IMG_PENDING_VERIFY;
    bool matches=job.format==1&&job.offset==running->address&&
        !strncmp(app->version,job.manifest.version,sizeof(job.manifest.version))&&
        app->secure_version==job.manifest.epoch;
    bool services=settings_ready()&&uart_is_driver_installed(1)&&uart_is_driver_installed(2)&&ethernet;
    switch(ognivo_ota_boot(job.state,pending,matches,services)){
        case BOOT_CONFIRM:
            ESP_ERROR_CHECK(esp_ota_mark_app_valid_cancel_rollback());
            transition(SUCCEEDED,"");
            break;
        case BOOT_REJECT:
            esp_ota_mark_app_invalid_rollback_and_reboot();
            esp_restart();
            break;
        case BOOT_SUCCESS:
            transition(SUCCEEDED,"");
            break;
        case BOOT_ROLLBACK:
            transition(ROLLED_BACK,"previous_slot");
            break;
        case BOOT_RETRY:
            transition(WAITING,"interrupted_upload");
            break;
        default:
            break;
    }
}
