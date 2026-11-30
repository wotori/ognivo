#include "ota.h"
#include "commands.h"
#include "identity.h"
#include "settings.h"
#include "diagnostics.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
static const char *field(const cJSON *o,const char *key){
    const char *v=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o,key));return v?v:"";
}
extern bool ognivo_deadline_live(const char *text,int64_t now);
cJSON *device_config(void){
    char *buf=calloc(1,6144);if(!buf)return NULL;
    int code=settings_action("config","",0,NULL,0,buf,6144);
    cJSON *o=code==200?cJSON_Parse(buf):NULL;free(buf);return o;
}
cJSON *run_remote_job(const cJSON *msg,const char *relay_host){
    const cJSON *body=cJSON_GetObjectItemCaseSensitive(msg,"body");
    const char *id=field(msg,"id"),*kind=field(msg,"type"),*job_id=field(body,"job_id");
    cJSON *out=cJSON_CreateObject();cJSON_AddStringToObject(out,"job_id",id);
    const char *state="failed",*reason="unsupported_command";
    if(!valid_uuid(id)||strcmp(id,job_id)){reason="invalid_job";}
    else if(!trusted_time()||!ognivo_deadline_live(field(body,"expires_at"),time(NULL))){state="expired";reason="deadline";}
    else if(!strcmp(kind,"ota.start")){
        cJSON *answer=ota_download(id,body,relay_host);if(answer){cJSON_Delete(out);return answer;}reason="release_rejected";
    }else if(!strcmp(kind,"diagnostics.collect")){
        cJSON_AddItemToObject(out,"events",diag_events());state="succeeded";reason=NULL;
    }else if(!strcmp(kind,"config.apply")||!strcmp(kind,"config.confirm")||!strcmp(kind,"config.cancel")){
        bool start=!strcmp(kind,"config.apply");
        const char *op=start?"start":!strcmp(kind,"config.confirm")?"confirm":"cancel";
        const char *target=start?id:field(body,"target_job_id");
        const cJSON *rev=cJSON_GetObjectItemCaseSensitive(body,start?"base_revision":"config_revision");
        char response[512]={0};int code=422;
        if(valid_uuid(target)&&cJSON_IsNumber(rev)&&rev->valuedouble>=0&&rev->valuedouble<=UINT32_MAX&&rev->valuedouble==(uint32_t)rev->valuedouble){
            if(start){
                cJSON *change=cJSON_CreateObject();
                cJSON_AddItemToObject(change,"config",cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(body,"config"),true));
                char *payload=cJSON_PrintUnformatted(change);cJSON_Delete(change);
                if(payload){code=settings_action(op,target,(uint32_t)rev->valuedouble,payload,strlen(payload),response,sizeof(response));free(payload);}
            }else{
                if(settings_action("job",target,0,NULL,0,response,sizeof(response))==200){
                    cJSON *j=cJSON_Parse(response);
                    if(cJSON_GetNumberValue(cJSON_GetObjectItem(j,"config_revision"))==rev->valuedouble)
                        code=settings_action(op,target,0,NULL,0,response,sizeof(response));
                    cJSON_Delete(j);
                }
            }
        }
        if(code==200){
            cJSON *j=cJSON_Parse(response);
            if(j){
                cJSON_AddStringToObject(out,"state",field(j,"state"));
                cJSON_AddItemToObject(out,"config_revision",cJSON_Duplicate(cJSON_GetObjectItem(j,"config_revision"),true));
                cJSON_Delete(j);return out;
            }
        }
        reason="config_rejected";
    }
    cJSON_AddStringToObject(out,"state",state);if(reason)cJSON_AddStringToObject(out,"reason",reason);return out;
}
