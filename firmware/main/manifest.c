#include "manifest.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "cJSON.h"
#include "mbedtls/base64.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"

static int decode(const char *src,size_t n,uint8_t *dst,size_t cap){
    if(!n || n%4==1 || n>8192)return -1;
    size_t len=(n+3)/4*4;
    unsigned char *in=malloc(len);if(!in)return -1;
    for(size_t i=0;i<n;i++){
        char c=src[i];
        if(c=='-')in[i]='+';
        else if(c=='_')in[i]='/';
        else if((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9'))in[i]=c;
        else{free(in);return -1;}
    }
    for(size_t i=n;i<len;i++)in[i]='=';
    size_t out=0;int r=mbedtls_base64_decode(dst,cap,&out,in,len);free(in);return r==0?(int)out:-1;
}
static size_t der_int(const uint8_t *raw,uint8_t *dest){
    unsigned i=0;while(i<31 && raw[i]==0)i++;
    size_t n=32-i;bool pad=(raw[i]&0x80)!=0;
    dest[0]=2;dest[1]=n+pad;if(pad)dest[2]=0;memcpy(dest+2+pad,raw+i,n);return 2+pad+n;
}
static const char *field(cJSON *o,const char *k){const char *s=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o,k));return s?s:"";}
static bool exact_u32(cJSON *o,const char *k,uint32_t max,uint32_t *out){
    cJSON *v=cJSON_GetObjectItemCaseSensitive(o,k);if(!cJSON_IsNumber(v)||v->valuedouble<0||v->valuedouble>max)return false;
    *out=(uint32_t)v->valuedouble;return v->valuedouble==(double)*out;
}
bool manifest_verify(const char *jws,const char *pem,manifest_t *m){
    if(!jws||strlen(jws)>8192)return false;
    const char *dot=strchr(jws,'.');const char *sig=dot?strchr(dot+1,'.'):NULL;if(!sig||strchr(sig+1,'.'))return false;
    uint8_t h[128],raw[64],hash[32],der[72];int hn=decode(jws,dot-jws,h,sizeof(h)-1);
    if(hn<=0||decode(sig+1,strlen(sig+1),raw,sizeof(raw))!=64)return false;
    h[hn]=0;
    cJSON *header=cJSON_ParseWithLengthOpts((char*)h,hn+1,NULL,true);
    bool ok=!strcmp(field(header,"alg"),"ES256") && !strcmp(field(header,"kid"),"bench-release") && cJSON_GetArraySize(header)==2;
    cJSON_Delete(header);if(!ok)return false;
    der[0]=0x30;size_t r=der_int(raw,der+2);size_t s=der_int(raw+32,der+2+r);der[1]=r+s;
    mbedtls_pk_context pk;mbedtls_pk_init(&pk);
    ok=mbedtls_sha256((const unsigned char*)jws,sig-jws,hash,0)==0 &&
        mbedtls_pk_parse_public_key(&pk,(const unsigned char*)pem,strlen(pem)+1)==0 &&
        mbedtls_pk_can_do(&pk,MBEDTLS_PK_ECDSA) && mbedtls_pk_get_bitlen(&pk)==256 &&
        mbedtls_pk_verify(&pk,MBEDTLS_MD_SHA256,hash,32,der,2+r+s)==0;
    mbedtls_pk_free(&pk);if(!ok)return false;
    uint8_t payload[1024];int n=decode(dot+1,sig-dot-1,payload,sizeof(payload)-1);if(n<=0)return false;payload[n]=0;
    cJSON *o=cJSON_ParseWithLengthOpts((char*)payload,n+1,NULL,true);if(!o)return false;
    const char *ver=field(o,"version"),*digest=field(o,"sha256"),*release=field(o,"release_id");
    bool hardware=false;cJSON *item=NULL;cJSON_ArrayForEach(item,cJSON_GetObjectItemCaseSensitive(o,"hw_revisions")){
        if(cJSON_IsString(item)&&!strcmp(item->valuestring,"bench-1"))hardware=true;
    }
    ok=hardware&&!strcmp(field(o,"model"),"ognivo-puls-g1")&&!strcmp(field(o,"channel"),"development")&&strlen(release)>0&&strlen(release)<=128&&
        strlen(ver)>0&&strlen(ver)<sizeof(m->version)&&strlen(digest)==64&&exact_u32(o,"image_size",4194304,&m->size)&&m->size>0&&exact_u32(o,"secure_version",32,&m->epoch);
    if(ok){
        for(int i=0;i<32;i++){char pair[3]={digest[2*i],digest[2*i+1],0};if(strspn(pair,"0123456789abcdef")!=2){ok=false;break;}m->sha[i]=(uint8_t)strtoul(pair,NULL,16);}
        memcpy(m->version,ver,strlen(ver)+1);
    }
    cJSON_Delete(o);return ok;
}
