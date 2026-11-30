#include "identity.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include "esp_random.h"
#include "nvs_flash.h"
#include "nvs.h"

device_identity_t unit;
char boot_id[37];
static bool time_set;

void uuid_v4(char out[37])
{
    uint8_t b[16];
    esp_fill_random(b,sizeof(b));
    b[6]=(b[6]&15)|64; b[8]=(b[8]&63)|128;
    snprintf(out,37,"%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]);
}
bool valid_uuid(const char *s)
{
    if (!s || strlen(s)!=36) return false;
    for (int i=0;i<36;i++) {
        if (i==8||i==13||i==18||i==23) { if (s[i]!='-') return false; }
        else if (!isxdigit((unsigned char)s[i])) return false;
    }
    return true;
}
bool identity_init(void)
{
    uuid_v4(boot_id);
    if (nvs_flash_init_partition("factory")!=ESP_OK) return false;
    nvs_handle_t h;
    if (nvs_open_from_partition("factory","board",NVS_READONLY,&h)!=ESP_OK) return false;
    bool ok=true;
#define LOAD(field,key) do { size_t n=sizeof(unit.field); if (nvs_get_str(h,key,unit.field,&n)!=ESP_OK || n<2) ok=false; } while(0)
    LOAD(id,"device_id"); LOAD(serial,"serial"); LOAD(host,"host"); LOAD(relay_host,"relay_host"); LOAD(relay_port,"relay_port");
    LOAD(ap_pass,"ap_pass"); LOAD(admin_salt,"admin_salt"); LOAD(admin_hash,"admin_hash");
    LOAD(local_cert,"local_cert"); LOAD(local_key,"local_key"); LOAD(client_cert,"client_cert"); LOAD(client_key,"client_key");
    LOAD(ca,"ca"); LOAD(release_pub,"release_pub");
    nvs_close(h);
    return ok && valid_uuid(unit.id);
}

bool trusted_time(void) { return __atomic_load_n(&time_set,__ATOMIC_ACQUIRE); }
bool service_set_time(int64_t epoch)
{
    if (epoch < 1704067200 || epoch > 4102444799) return false;
    nvs_handle_t h;
    if (nvs_open("clock",NVS_READWRITE,&h)!=ESP_OK) return false;
    int64_t floor=0;
    esp_err_t err=nvs_get_i64(h,"floor",&floor);
    bool ok=(err==ESP_OK || err==ESP_ERR_NVS_NOT_FOUND) && epoch>=floor;
    if (ok) ok=nvs_set_i64(h,"floor",epoch)==ESP_OK && nvs_commit(h)==ESP_OK;
    nvs_close(h);
    if (ok) {
        struct timeval tv={.tv_sec=epoch};
        ok=settimeofday(&tv,NULL)==0;
        __atomic_store_n(&time_set,ok,__ATOMIC_RELEASE);
    }
    return ok;
}
