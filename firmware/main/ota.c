#include "ota.h"
#include "diagnostics.h"
#include "identity.h"
#include "manifest.h"
#include "ports.h"
#include "settings.h"
#include "web_api.h"
#include <string.h>
#include "driver/uart.h"
#include "esp_app_desc.h"
#include "esp_ota_ops.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/sha256.h"
#include "nvs.h"

typedef enum {WAITING=1,RECEIVING,STAGED,REBOOTING,SUCCEEDED,FAILED,ROLLED_BACK} state_t;
typedef struct {uint32_t format;char id[37];uint8_t manifest_hash[32];manifest_t manifest;state_t state;
    uint32_t offset;char reason[40];} record_t;
static record_t job;
static const char *states[]={"","awaiting_image","receiving","staged","rebooting","succeeded","failed","rolled_back"};
static bool persist(const record_t *next){
    nvs_handle_t h;if(nvs_open_from_partition("runtime","ota",NVS_READWRITE,&h)!=ESP_OK)return false;
    bool ok=nvs_set_blob(h,"record",next,sizeof(*next))==ESP_OK&&nvs_commit(h)==ESP_OK;nvs_close(h);
    if(ok)job=*next;
    return ok;
}
static bool transition(state_t state,const char *why){
    record_t next=job;next.state=state;strlcpy(next.reason,why,sizeof(next.reason));return persist(&next);
}
static cJSON *summary(void){
    cJSON *o=cJSON_CreateObject();cJSON_AddStringToObject(o,"job_id",job.id);cJSON_AddStringToObject(o,"kind","firmware_update");
    cJSON_AddStringToObject(o,"state",states[job.state]);if(job.reason[0])cJSON_AddStringToObject(o,"reason",job.reason);
    if(job.state==STAGED||job.state==SUCCEEDED)cJSON_AddNumberToObject(o,"progress_percent",100);
    cJSON_AddStringToObject(o,"active_slot",esp_ota_get_running_partition()->label);
    if(job.state==SUCCEEDED)cJSON_AddStringToObject(o,"applied_version",esp_app_get_description()->version);
    return o;
}
cJSON *ota_lookup(const char *id){return job.format==1&&!strcmp(id,job.id)?summary():NULL;}
static esp_err_t create(httpd_req_t *r){
    char key[40];if(!api_header(r,"Idempotency-Key",key,sizeof(key))||!valid_uuid(key))return api_error(r,400,"invalid_idempotency_key");
    cJSON *body=api_body(r,8300);const char *jws=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(body,"manifest_jws"));
    record_t next={.format=1,.state=WAITING};const esp_partition_t *slot=esp_ota_get_next_update_partition(NULL);
    bool ok=slot&&jws&&manifest_verify(jws,unit.release_pub,&next.manifest)&&next.manifest.size<=slot->size&&
        next.manifest.epoch>=esp_app_get_description()->secure_version&&mbedtls_sha256((const unsigned char*)jws,strlen(jws),next.manifest_hash,0)==0;
    cJSON_Delete(body);if(!ok)return api_error(r,422,"invalid_manifest");
    if(job.format && !strcmp(key,job.id)){
        if(memcmp(job.manifest_hash,next.manifest_hash,32))return api_error(r,409,"conflict");
        return api_json(r,202,summary());
    }
    if(job.state==REBOOTING||job.state==RECEIVING||job.state==STAGED)return api_error(r,409,"busy");
    strlcpy(next.id,key,sizeof(next.id));next.offset=slot->address;
    if(!persist(&next))return api_error(r,503,"storage");
    return api_json(r,202,summary());
}
static esp_err_t upload(httpd_req_t *r){
    const esp_partition_t *slot=esp_ota_get_next_update_partition(NULL);
    if(!slot||slot->address!=job.offset||r->content_len!=job.manifest.size)return api_error(r,422,"image_size_or_slot");
    if(job.state!=WAITING&&job.state!=STAGED)return api_error(r,409,"wrong_job_state");
    if(!port_claim(1,200))return api_error(r,409,"port_busy");
    if(!port_claim(2,200)){port_release(1);return api_error(r,409,"port_busy");}
    bool replay=job.state==STAGED;
    bool ok=replay||transition(RECEIVING,"");esp_ota_handle_t handle=0;
    if(ok&&!replay)ok=esp_ota_begin(slot,job.manifest.size,&handle)==ESP_OK;
    mbedtls_sha256_context sha;mbedtls_sha256_init(&sha);ok=ok&&mbedtls_sha256_starts(&sha,0)==0;
    uint8_t buf[2048],digest[32];size_t done=0;int64_t deadline=esp_timer_get_time()+180000000;
    while(ok&&done<r->content_len&&esp_timer_get_time()<deadline){
        size_t chunk=r->content_len-done;if(chunk>sizeof(buf))chunk=sizeof(buf);
        int n=httpd_req_recv(r,(char*)buf,chunk);if(n<=0){ok=false;break;}
        ok=(replay||esp_ota_write(handle,buf,n)==ESP_OK)&&mbedtls_sha256_update(&sha,buf,n)==0;done+=n;
    }
    ok=ok&&done==r->content_len&&mbedtls_sha256_finish(&sha,digest)==0&&!memcmp(job.manifest.sha,digest,32);
    mbedtls_sha256_free(&sha);
    if(handle){if(ok)ok=esp_ota_end(handle)==ESP_OK;else esp_ota_abort(handle);}
    esp_app_desc_t app;
    ok=ok&&esp_ota_get_partition_description(slot,&app)==ESP_OK&&
        strncmp(app.project_name,"ognivo-puls-g1",sizeof(app.project_name))==0&&
        strncmp(app.version,job.manifest.version,sizeof(app.version))==0&&app.secure_version==job.manifest.epoch;
    if(!replay&&!transition(ok?STAGED:WAITING,ok?"":"image_rejected"))ok=false;
    port_release(2);port_release(1);diag_event(DIAG_OTA,ok);
    if(!ok)return api_error(r,422,"image_rejected");
    return api_json(r,200,summary());
}
static void reboot_task(void *ctx){vTaskDelay(pdMS_TO_TICKS(800));esp_restart();}
static esp_err_t activate(httpd_req_t *r){
    char key[40];if(!api_header(r,"Idempotency-Key",key,sizeof(key))||!valid_uuid(key))return api_error(r,400,"invalid_idempotency_key");
    if(job.state==REBOOTING||job.state==SUCCEEDED)return api_json(r,202,summary());
    const esp_partition_t *slot=esp_ota_get_next_update_partition(NULL);
    if(job.state!=STAGED||!slot||slot->address!=job.offset)return api_error(r,409,"not_staged");
    if(!transition(REBOOTING,""))return api_error(r,503,"storage");
    if(esp_ota_set_boot_partition(slot)!=ESP_OK){transition(FAILED,"boot_selection");return api_error(r,422,"boot_selection");}
    esp_err_t result=api_json(r,202,summary());
    if(xTaskCreate(reboot_task,"ota-reboot",2048,NULL,4,NULL)!=pdPASS)esp_restart();
    return result;
}
esp_err_t ota_route(httpd_req_t *r){
    const char *base="/api/v1/firmware/jobs";size_t n=strlen(base);
    if(r->method==HTTP_POST&&!strcmp(r->uri,base))return create(r);
    const char *tail=r->uri+n;
    if(*tail!='/'||strlen(++tail)<37||job.format!=1||strncmp(tail,job.id,36))return api_error(r,404,"unknown_job");
    if(r->method==HTTP_PUT&&!strcmp(tail+36,"/image"))return upload(r);
    if(r->method==HTTP_POST&&!strcmp(tail+36,"/activate"))return activate(r);
    return api_error(r,404,"not_found");
}
void ota_boot_health(void){
    nvs_handle_t h;size_t len=sizeof(job);
    if(nvs_open_from_partition("runtime","ota",NVS_READONLY,&h)==ESP_OK){
        if(nvs_get_blob(h,"record",&job,&len)!=ESP_OK||len!=sizeof(job)||job.format!=1||job.state<WAITING||job.state>ROLLED_BACK||job.id[36]!=0)memset(&job,0,sizeof(job));
        nvs_close(h);
    }
    const esp_partition_t *running=esp_ota_get_running_partition();esp_ota_img_states_t state;
    if(esp_ota_get_state_partition(running,&state)==ESP_OK&&state==ESP_OTA_IMG_PENDING_VERIFY){
        bool healthy=settings_ready()&&uart_is_driver_installed(1)&&uart_is_driver_installed(2)&&ethernet&&
            job.state==REBOOTING&&job.offset==running->address;
        if(!healthy){esp_ota_mark_app_invalid_rollback_and_reboot();esp_restart();}
        ESP_ERROR_CHECK(esp_ota_mark_app_valid_cancel_rollback());
    }
    if(job.state==REBOOTING) {
        bool applied=running->address==job.offset&&!strncmp(esp_app_get_description()->version,job.manifest.version,32);
        transition(applied?SUCCEEDED:ROLLED_BACK,applied?"":"previous_slot");
    }else if(job.state==RECEIVING)transition(WAITING,"interrupted_upload");
}
