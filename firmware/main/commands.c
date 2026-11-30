#include "ota.h"
#include "commands.h"
#include "identity.h"
#include "settings.h"
#include "diagnostics.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
static const char *field(const cJSON *o,const char *key){
    const char *v=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o,key));return v?v:"";
}
static bool deadline_valid(const char *text){
    if(!trusted_time())return false;
    struct tm tm={0};char *rest=strptime(text,"%Y-%m-%dT%H:%M:%S",&tm);
    if(!rest)return false;
    if(*rest=='.'){++rest;if(!isdigit((unsigned char)*rest))return false;while(isdigit((unsigned char)*rest))++rest;}
    int offset=0;
    if(!strcmp(rest,"Z"))offset=0;
    else{
        if(strlen(rest)!=6 || (*rest!='+' && *rest!='-') || rest[3]!=':' ||
            !isdigit((unsigned char)rest[1])||!isdigit((unsigned char)rest[2])||
            !isdigit((unsigned char)rest[4])||!isdigit((unsigned char)rest[5]))return false;
        int h=10*(rest[1]-'0')+rest[2]-'0',m=10*(rest[4]-'0')+rest[5]-'0';
        if(h>23||m>59)return false;
        offset=(h*3600+m*60)*(*rest=='-'?-1:1);
    }
    time_t expiry=mktime(&tm)-offset,now=time(NULL);
    return expiry>now&&expiry-now<=86400;
}
cJSON *device_config(void){
    char *buf=calloc(1,6144);if(!buf)return NULL;
    int code=settings_action("config","",0,NULL,0,buf,6144);
    cJSON *o=code==200?cJSON_Parse(buf):NULL;free(buf);return o;
}
cJSON *run_remote_job(const cJSON *msg){
    const cJSON *body=cJSON_GetObjectItemCaseSensitive(msg,"body");
    const char *id=field(msg,"id"),*kind=field(msg,"type"),*job_id=field(body,"job_id");
    cJSON *out=cJSON_CreateObject();cJSON_AddStringToObject(out,"job_id",id);
    const char *state="failed",*reason="unsupported_command";
    if(!valid_uuid(id)||strcmp(id,job_id)){reason="invalid_job";}
    else if(!deadline_valid(field(body,"expires_at"))){state="expired";reason="deadline";}
    else if(!strcmp(kind,"ota.start")){
        cJSON *answer=ota_download(id,body);if(answer){cJSON_Delete(out);return answer;}reason="release_rejected";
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
