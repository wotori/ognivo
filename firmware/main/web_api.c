#include "spool.h"
#include "commands.h"
#include "ota.h"
#include "diagnostics.h"
#include "web_api.h"
#include "identity.h"
#include "settings.h"
#include "service_ap.h"
#include "ports.h"
#include <ctype.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "esp_https_server.h"
#include "esp_app_desc.h"
#include "esp_heap_caps.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/pkcs5.h"
#include "nvs.h"

extern const char page_start[] asm("_binary_index_html_start");
extern const char page_end[] asm("_binary_index_html_end");
typedef struct {uint32_t remaining_seconds;bool limited,viewer;char token[65],csrf[65];} session_t;
_Static_assert(sizeof(session_t)==136,"Rust HTTPS session view ABI");
enum {SESSION_MISSING,SESSION_CSRF,SESSION_VALID};
extern bool ognivo_web_origin(const char *origin,const char *host);
extern bool ognivo_web_host(const char *header,const char *host);
extern bool ognivo_web_login_allowed(int64_t now);
extern void ognivo_web_login_failed(int64_t now);
extern void ognivo_web_session_open(int64_t now,bool limited,bool viewer,session_t *out);
extern int ognivo_web_session_check(const char *cookies,const char *csrf,int64_t now,session_t *out);
extern void ognivo_web_session_close(const session_t *session);
extern void ognivo_web_session_clear(void);
extern bool ognivo_web_access(bool limited,bool viewer,bool write);
static const char *http_status(int n){
    switch(n){case 200:return "200 OK";case 202:return "202 Accepted";case 204:return "204 No Content";case 400:return "400 Bad Request";
    case 401:return "401 Unauthorized";case 403:return "403 Forbidden";case 404:return "404 Not Found";case 409:return "409 Conflict";
    case 412:return "412 Precondition Failed";case 413:return "413 Content Too Large";case 422:return "422 Unprocessable Content";
    case 428:return "428 Precondition Required";case 429:return "429 Too Many Requests";default:return "503 Service Unavailable";}
}
static void headers(httpd_req_t *r,int status,const char *type){
    httpd_resp_set_status(r,http_status(status));httpd_resp_set_type(r,type);
    httpd_resp_set_hdr(r,"Cache-Control","no-store");httpd_resp_set_hdr(r,"X-Content-Type-Options","nosniff");
    httpd_resp_set_hdr(r,"Referrer-Policy","no-referrer");
}
esp_err_t api_json(httpd_req_t *r,int status,cJSON *body){
    if(!body)return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"memory");
    char *s=cJSON_PrintUnformatted(body);cJSON_Delete(body);if(!s)return ESP_FAIL;
    headers(r,status,status>=400?"application/problem+json":"application/json");
    esp_err_t err=httpd_resp_sendstr(r,s);free(s);return err;
}
esp_err_t api_error(httpd_req_t *r,int status,const char *code){
    cJSON *p=cJSON_CreateObject();cJSON_AddNumberToObject(p,"status",status);cJSON_AddStringToObject(p,"code",code);
    cJSON_AddStringToObject(p,"title",code);return api_json(r,status,p);
}
bool api_header(httpd_req_t *r,const char *name,char *out,size_t cap){
    size_t n=httpd_req_get_hdr_value_len(r,name);
    return n>0 && n<cap && httpd_req_get_hdr_value_str(r,name,out,cap)==ESP_OK;
}
static char *read_body(httpd_req_t *r,size_t max){
    if(!r->content_len||r->content_len>max)return NULL;
    char *buf=calloc(1,r->content_len+1);
    if(!buf)return NULL;
    size_t n=0;int64_t until=esp_timer_get_time()+10000000;
    while(n<r->content_len && esp_timer_get_time()<until){int k=httpd_req_recv(r,buf+n,r->content_len-n);if(k<=0)break;n+=k;}
    if(n!=r->content_len||memchr(buf,0,n)){free(buf);return NULL;}
    return buf;
}
cJSON *api_body(httpd_req_t *r,size_t max){
    char *s=read_body(r,max);if(!s)return NULL;
    cJSON *obj=cJSON_ParseWithLengthOpts(s,r->content_len+1,NULL,true);free(s);return obj;
}
static const char *field(cJSON *o,const char *key){const char *s=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o,key));return s?s:"";}
static void hex(const uint8_t *b,int n,char *out){
    const char *digits="0123456789abcdef";for(int i=0;i<n;i++){out[2*i]=digits[b[i]>>4];out[2*i+1]=digits[b[i]&15];}out[2*n]=0;
}
static bool equal(const char *a,const char *b,size_t n){return mbedtls_ct_memcmp(a,b,n)==0;}
static bool derive(const char *password,const char *salt,char out[65]){
    uint8_t raw[16],hash[32];if(strlen(salt)!=32)return false;
    for(int i=0;i<16;i++){
        int a=isdigit((unsigned char)salt[2*i])?salt[2*i]-'0':salt[2*i]-'a'+10;
        int b=isdigit((unsigned char)salt[2*i+1])?salt[2*i+1]-'0':salt[2*i+1]-'a'+10;
        if(a<0||a>15||b<0||b>15)return false;
        raw[i]=(a<<4)|b;
    }
    if(mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256,(const unsigned char *)password,strlen(password),raw,16,100000,32,hash))return false;
    hex(hash,32,out);return true;
}
typedef struct {char salt[33],hash[65];} password_t;
static bool password_record(password_t *value,bool *limited){
    nvs_handle_t h;*limited=false;esp_err_t e=nvs_open_from_partition("runtime","users",NVS_READONLY,&h);
    if(e==ESP_OK){size_t n=sizeof(*value);e=nvs_get_blob(h,"admin",value,&n);nvs_close(h);
        if(e==ESP_OK)return n==sizeof(*value)&&value->salt[32]==0&&value->hash[64]==0;}
    if(e!=ESP_ERR_NVS_NOT_FOUND)return false;
    strlcpy(value->salt,unit.admin_salt,sizeof(value->salt));strlcpy(value->hash,unit.admin_hash,sizeof(value->hash));*limited=true;return true;
}
static esp_err_t session_reply(httpd_req_t *r,const session_t *s){
    cJSON *obj=cJSON_CreateObject();cJSON_AddStringToObject(obj,"role",s->viewer?"viewer":"admin");cJSON_AddStringToObject(obj,"csrf_token",s->csrf);
    time_t expires=time(NULL)+s->remaining_seconds;struct tm tm;gmtime_r(&expires,&tm);char utc[32];strftime(utc,sizeof(utc),"%Y-%m-%dT%H:%M:%SZ",&tm);
    cJSON_AddStringToObject(obj,"expires_at",utc);cJSON_AddBoolToObject(obj,"password_change_required",s->limited);return api_json(r,200,obj);
}
static esp_err_t login(httpd_req_t *r){
    int64_t now=esp_timer_get_time();if(!ognivo_web_login_allowed(now))return api_error(r,429,"login_backoff");
    cJSON *obj=api_body(r,512);if(!obj)return api_error(r,400,"invalid_login");
    const char *name=field(obj,"username"),*pw=field(obj,"password");bool limited=false;
    password_t p;char hash[65]={0};
    bool ok=password_record(&p,&limited)&&strlen(pw)>0&&strlen(pw)<=128&&derive(pw,p.salt,hash)&&equal(hash,p.hash,64)&&!strcmp(name,"admin");
    cJSON_Delete(obj);
    if(!ok){ognivo_web_login_failed(esp_timer_get_time());return api_error(r,401,"invalid_login");}
    if(limited&&!service_window())return api_error(r,403,"physical_service_required");
    session_t session;
    ognivo_web_session_open(esp_timer_get_time(),limited,false,&session);
    char cookie[160];snprintf(cookie,sizeof(cookie),"gateway_session=%s; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=%"PRIu32,session.token,session.remaining_seconds);
    httpd_resp_set_hdr(r,"Set-Cookie",cookie);return session_reply(r,&session);
}
static int authenticate(httpd_req_t *r,bool write,session_t *out){
    char cookies[384],csrf[70]={0};
    if(!api_header(r,"Cookie",cookies,sizeof(cookies)))return SESSION_MISSING;
    if(write&&!api_header(r,"X-CSRF-Token",csrf,sizeof(csrf)))csrf[0]=0;
    return ognivo_web_session_check(cookies,write?csrf:NULL,esp_timer_get_time(),out);
}
static esp_err_t change_password(httpd_req_t *r){
    cJSON *o=api_body(r,256);const char *pw=field(o,"password");uint8_t salt[16];esp_fill_random(salt,16);
    password_t rec;hex(salt,16,rec.salt);
    bool ok=strlen(pw)>=12&&strlen(pw)<=128&&derive(pw,rec.salt,rec.hash);cJSON_Delete(o);
    if(!ok)return api_error(r,422,"invalid_password");
    nvs_handle_t h;if(nvs_open_from_partition("runtime","users",NVS_READWRITE,&h)!=ESP_OK)return api_error(r,503,"storage");
    ok=nvs_set_blob(h,"admin",&rec,sizeof(rec))==ESP_OK&&nvs_commit(h)==ESP_OK;nvs_close(h);
    if(!ok)return api_error(r,503,"storage");
    ognivo_web_session_clear();headers(r,204,"application/json");return httpd_resp_send(r,NULL,0);
}
cJSON *device_status(void){
    const esp_partition_t *slot=esp_ota_get_running_partition();
    cJSON *s=cJSON_CreateObject();cJSON_AddStringToObject(s,"device_id",unit.id);cJSON_AddStringToObject(s,"serial",unit.serial);
    cJSON_AddStringToObject(s,"fw_version",esp_app_get_description()->version);cJSON_AddStringToObject(s,"hw_revision","bench-1");
    cJSON_AddStringToObject(s,"active_slot",slot->label);
    cJSON_AddNumberToObject(s,"dropped_measurements",spool_dropped());
    cJSON_AddNumberToObject(s,"free_internal_bytes",heap_caps_get_free_size(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT));
    cJSON_AddNumberToObject(s,"minimum_internal_bytes",heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT));
    cJSON_AddNumberToObject(s,"free_psram_bytes",heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    cJSON_AddNumberToObject(s,"active_config_revision",settings_current().revision);
    cJSON_AddStringToObject(s,"link",__atomic_load_n(&relay_online,__ATOMIC_ACQUIRE)?"online":"offline");
    cJSON_AddStringToObject(s,"time_quality",trusted_time()?"trusted":"unknown");cJSON_AddNullToObject(s,"observed_at");
    cJSON *ports=cJSON_AddObjectToObject(s,"ports");
    for(int p=1;p<=2;p++){
        port_stats_t st=port_stats(p);cJSON *o=cJSON_AddObjectToObject(ports,p==1?"rs232":"rs485");
        cJSON_AddStringToObject(o,"state",settings_current().uart[p-1].enabled?(port_busy(p)?"leased":"idle"):"disabled");
        cJSON_AddNumberToObject(o,"rx_bytes",st.rx);cJSON_AddNumberToObject(o,"tx_bytes",st.tx);cJSON_AddNumberToObject(o,"timeouts",st.timeouts);
        cJSON_AddNumberToObject(o,"crc_errors",st.errors);cJSON_AddNumberToObject(o,"overruns",st.overruns);
    }
    return s;
}
static esp_err_t set_clock(httpd_req_t *r){
    if(!service_window())return api_error(r,403,"physical_service_required");
    cJSON *obj=api_body(r,96);const char *s=field(obj,"utc");struct tm tm={0};char *end=strptime(s,"%Y-%m-%dT%H:%M:%SZ",&tm);
    bool ok=end && *end==0 && service_set_time((int64_t)mktime(&tm));cJSON_Delete(obj);
    if(!ok)return api_error(r,422,"invalid_time");
    return api_json(r,200,device_status());
}
static esp_err_t config_action(httpd_req_t *r,const char *op,const char *id){
    char key[48]={0},match[32]={0};uint32_t base=0;char *body=NULL;
    if(!strcmp(op,"start")||!strcmp(op,"confirm")){
        if(!api_header(r,"Idempotency-Key",key,sizeof(key))||!valid_uuid(key))return api_error(r,400,"invalid_idempotency_key");
    }
    if(!strcmp(op,"start")){
        if(!api_header(r,"If-Match",match,sizeof(match)))return api_error(r,428,"revision_required");
        int consumed=0;
        if(sscanf(match,"\"%"SCNu32"\"%n",&base,&consumed)!=1 || match[consumed])return api_error(r,412,"stale_revision");
        body=read_body(r,4096);if(!body)return api_error(r,422,"invalid_config");id=key;
    }
    char *reply=calloc(1,6144);if(!reply){free(body);return api_error(r,503,"memory");}
    int result=settings_action(op,id?id:"",base,body,body?r->content_len:0,reply,6144);free(body);
    cJSON *obj=cJSON_Parse(reply);free(reply);
    if(!obj)return api_error(r,503,"storage");
    char tag[32];
    if(result==200&&!strcmp(op,"config")){
        snprintf(tag,sizeof(tag),"\"%.0f\"",cJSON_GetNumberValue(cJSON_GetObjectItem(obj,"active_revision")));httpd_resp_set_hdr(r,"ETag",tag);
    }
    if(result==200 && strcmp(op,"config") && strcmp(op,"job"))result=202;
    return api_json(r,result,obj);
}
static esp_err_t route(httpd_req_t *r){
    char host[140],origin[160];
    if(!api_header(r,"Host",host,sizeof(host))||!ognivo_web_host(host,unit.host))return api_error(r,403,"invalid_host");
    bool write=r->method!=HTTP_GET;
    if(write){
        if(!api_header(r,"Origin",origin,sizeof(origin))||!ognivo_web_origin(origin,unit.host))return api_error(r,403,"invalid_origin");
    }
    const char *path=r->uri;
    if(!strcmp(path,"/")&&!write){
        headers(r,200,"text/html; charset=utf-8");
        httpd_resp_set_hdr(r,"Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'");
        return httpd_resp_send(r,page_start,page_end-page_start-1);
    }
    extern const char js_start[] asm("_binary_app_js_start"),js_end[] asm("_binary_app_js_end");
    extern const char css_start[] asm("_binary_style_css_start"),css_end[] asm("_binary_style_css_end");
    if(!strcmp(path,"/app.js")&&!write){headers(r,200,"text/javascript");return httpd_resp_send(r,js_start,js_end-js_start-1);}
    if(!strcmp(path,"/style.css")&&!write){headers(r,200,"text/css");return httpd_resp_send(r,css_start,css_end-css_start-1);}
    if(!strcmp(path,"/api/v1/session")&&r->method==HTTP_POST)return login(r);
    session_t session;
    int auth=authenticate(r,write,&session);
    if(auth==SESSION_CSRF)return api_error(r,403,"csrf");
    if(auth!=SESSION_VALID)return api_error(r,401,"login_required");
    if(!strcmp(path,"/api/v1/session")){
        if(!write)return session_reply(r,&session);
        if(r->method==HTTP_DELETE){
            ognivo_web_session_close(&session);
            headers(r,204,"application/json");
            httpd_resp_set_hdr(r,"Set-Cookie","gateway_session=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
            return httpd_resp_send(r,NULL,0);
        }
    }
    if(!strcmp(path,"/api/v1/admin/password")&&r->method==HTTP_PUT&&!session.viewer)return change_password(r);
    if(!ognivo_web_access(session.limited,session.viewer,write))return api_error(r,403,"insufficient_role");
    if(!strcmp(path,"/api/v1/diagnostics")&&!write)return api_json(r,200,diag_events());
    if(!strcmp(path,"/api/v1/status")&&!write)return api_json(r,200,device_status());
    if(!strcmp(path,"/api/v1/time")&&r->method==HTTP_PUT)return set_clock(r);
    if(!strcmp(path,"/api/v1/config")&&!write)return config_action(r,"config",NULL);
    if(!strcmp(path,"/api/v1/config/trials")&&r->method==HTTP_POST)return config_action(r,"start",NULL);
    const char prefix[]="/api/v1/config/trials/";
    if(!strncmp(path,prefix,sizeof(prefix)-1)){
        const char *part=path+sizeof(prefix)-1;if(strlen(part)<36)return api_error(r,404,"unknown_job");
        char id[37];memcpy(id,part,36);id[36]=0;
        if(valid_uuid(id) && r->method==HTTP_POST&&!strcmp(part+36,"/confirm"))return config_action(r,"confirm",id);
        if(valid_uuid(id) && r->method==HTTP_DELETE&&!part[36])return config_action(r,"cancel",id);
    }
    if(!strncmp(path,"/api/v1/firmware/jobs",21) && write)return ota_route(r);
    if(!strncmp(path,"/api/v1/jobs/",13)&&!write&&valid_uuid(path+13)){
        cJSON *item=ota_lookup(path+13);if(item)return api_json(r,200,item);
        return config_action(r,"job",path+13);
    }
    return api_error(r,404,"not_found");
}
void management_start(void){
    httpd_ssl_config_t cfg=HTTPD_SSL_CONFIG_DEFAULT();
    cfg.httpd.uri_match_fn=httpd_uri_match_wildcard;cfg.httpd.stack_size=12288;cfg.httpd.max_open_sockets=3;cfg.httpd.lru_purge_enable=true;
    cfg.servercert=(const uint8_t*)unit.local_cert;cfg.servercert_len=strlen(unit.local_cert)+1;
    cfg.prvtkey_pem=(const uint8_t*)unit.local_key;cfg.prvtkey_len=strlen(unit.local_key)+1;
    httpd_handle_t server;ESP_ERROR_CHECK(httpd_ssl_start(&server,&cfg));
    httpd_method_t methods[]={HTTP_GET,HTTP_POST,HTTP_PUT,HTTP_DELETE};
    for(unsigned i=0;i<4;i++){httpd_uri_t uri={.uri="/*",.method=methods[i],.handler=route};ESP_ERROR_CHECK(httpd_register_uri_handler(server,&uri));}
}
