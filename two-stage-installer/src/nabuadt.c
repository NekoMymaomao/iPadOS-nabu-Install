// nabuadt: build a fully personalized nabu ADT from the official base template.
// - patches Wi-Fi/BT MACs (chosen + wlan + bluetooth address-hci + BT NVM tags)
// - patches SoC-derived platform UUID, USB serial, compatibility serial, RTC offset
// - fills random-seed, optionally new image4/fairplay keys
// - patches darwinboot-memory-size
// - adds rmtfs-* properties packed as NRF1 from modemst1/modemst2/fsg/fsc
// Usage: nabuadt <template.adt> <out.adt> [options]
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <linux/fs.h>

#define MAX_ADT (16*1024*1024)
#define PAGE 4096

static uint32_t le32(const uint8_t*p){return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static uint16_t le16(const uint8_t*p){return (uint16_t)p[0]|((uint16_t)p[1]<<8);}
static void put32(uint8_t*p,uint32_t v){p[0]=v;p[1]=v>>8;p[2]=v>>16;p[3]=v>>24;}
static void put64(uint8_t*p,uint64_t v){for(int i=0;i<8;i++)p[i]=(uint8_t)(v>>(8*i));}
static int hexval(int c){if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return -1;}
static int parse_hex6(const char*s,uint8_t out[6]){
    if(strlen(s)<12)return -1;
    for(int i=0;i<6;i++){int a=hexval(s[2*i]),b=hexval(s[2*i+1]);if(a<0||b<0)return -1;out[i]=(uint8_t)((a<<4)|b);}
    return 0;
}
static int valid_mac(const uint8_t m[6]){return (m[0]|m[1]|m[2]|m[3]|m[4]|m[5])!=0 && !(m[0]&1) && memcmp(m,"\xff\xff\xff\xff\xff\xff",6)!=0;}

// ---------- SHA1 (for UUIDv5 / USB serial) ----------
typedef struct { uint32_t h[5]; uint64_t len; uint8_t buf[64]; size_t blen; } SHA1_CTX;
static uint32_t rol32(uint32_t x,int n){return (x<<n)|(x>>(32-n));}
static void sha1_transform(SHA1_CTX*c,const uint8_t*b){
    uint32_t w[80];
    for(int i=0;i<16;i++) w[i]=(uint32_t)b[4*i]<<24|(uint32_t)b[4*i+1]<<16|(uint32_t)b[4*i+2]<<8|b[4*i+3];
    for(int i=16;i<80;i++) w[i]=rol32(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);
    uint32_t a=c->h[0],bb=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4];
    for(int i=0;i<80;i++){
        uint32_t f,k;
        if(i<20){f=(bb&cc)|((~bb)&d);k=0x5A827999;}
        else if(i<40){f=bb^cc^d;k=0x6ED9EBA1;}
        else if(i<60){f=(bb&cc)|(bb&d)|(cc&d);k=0x8F1BBCDC;}
        else{f=bb^cc^d;k=0xCA62C1D6;}
        uint32_t t=rol32(a,5)+f+e+k+w[i];
        e=d;d=cc;cc=rol32(bb,30);bb=a;a=t;
    }
    c->h[0]+=a;c->h[1]+=bb;c->h[2]+=cc;c->h[3]+=d;c->h[4]+=e;
}
static void sha1_init(SHA1_CTX*c){c->h[0]=0x67452301;c->h[1]=0xEFCDAB89;c->h[2]=0x98BADCFE;c->h[3]=0x10325476;c->h[4]=0xC3D2E1F0;c->len=0;c->blen=0;}
static void sha1_update(SHA1_CTX*c,const void*data,size_t n){
    const uint8_t*p=data;c->len+=n;
    while(n){size_t take=64-c->blen;if(take>n)take=n;memcpy(c->buf+c->blen,p,take);c->blen+=take;p+=take;n-=take;if(c->blen==64){sha1_transform(c,c->buf);c->blen=0;}}
}
static void sha1_final(SHA1_CTX*c,uint8_t out[20]){
    uint64_t bits=c->len*8;uint8_t pad=0x80;sha1_update(c,&pad,1);uint8_t z=0;while(c->blen!=56)sha1_update(c,&z,1);
    uint8_t lenb[8];for(int i=0;i<8;i++)lenb[i]=(uint8_t)(bits>>(56-8*i));sha1_update(c,lenb,8);
    for(int i=0;i<5;i++){out[4*i]=c->h[i]>>24;out[4*i+1]=c->h[i]>>16;out[4*i+2]=c->h[i]>>8;out[4*i+3]=c->h[i];}
}
static void uuid5_url(const char*name,uint8_t out[16]){
    static const uint8_t ns[16]={0x6b,0xa7,0xb8,0x11,0x9d,0xad,0x11,0xd1,0x80,0xb4,0x00,0xc0,0x4f,0xd4,0x30,0xc8};
    SHA1_CTX c;uint8_t h[20];sha1_init(&c);sha1_update(&c,ns,16);sha1_update(&c,name,strlen(name));sha1_final(&c,h);
    memcpy(out,h,16);out[6]=(out[6]&0x0f)|0x50;out[8]=(out[8]&0x3f)|0x80;
}
static void format_uuid(const uint8_t b[16],char out[37]){
    snprintf(out,37,"%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]);
}
static void usb_serial_from_uuid(const uint8_t uuid[16],char out[41]){
    SHA1_CTX c;uint8_t h[20];sha1_init(&c);sha1_update(&c,"nabu-usb:",9);sha1_update(&c,uuid,16);sha1_final(&c,h);
    for(int i=0;i<20;i++) sprintf(out+2*i,"%02x",h[i]);
    out[40]=0;
}

// ---------- files / random ----------
static int read_random(void*buf,size_t n){int fd=open("/dev/urandom",O_RDONLY);if(fd<0)return -1;size_t done=0;while(done<n){ssize_t r=read(fd,(uint8_t*)buf+done,n-done);if(r<=0){close(fd);return -1;}done+=r;}close(fd);return 0;}
static uint8_t *read_all(const char*path,size_t*outlen){
    int fd=open(path,O_RDONLY);if(fd<0){fprintf(stderr,"nabuadt: open %s: %s\n",path,strerror(errno));return NULL;}
    struct stat st;if(fstat(fd,&st)!=0){close(fd);return NULL;}
    uint64_t sz=0;
    if(S_ISBLK(st.st_mode)){if(ioctl(fd,BLKGETSIZE64,&sz)!=0){fprintf(stderr,"nabuadt: BLKGETSIZE64 %s: %s\n",path,strerror(errno));close(fd);return NULL;}}
    else sz=(uint64_t)st.st_size;
    if(sz==0 || sz>MAX_ADT*2){fprintf(stderr,"nabuadt: bad size %llu for %s\n",(unsigned long long)sz,path);close(fd);return NULL;}
    uint8_t*b=malloc((size_t)sz);if(!b){close(fd);return NULL;}
    size_t done=0;while(done<sz){ssize_t r=read(fd,b+done,(size_t)(sz-done));if(r<=0){fprintf(stderr,"nabuadt: short read %s\n",path);free(b);close(fd);return NULL;}done+=r;}
    close(fd);*outlen=(size_t)sz;return b;
}
static char *read_text(const char*path,size_t*outlen){
    int fd=open(path,O_RDONLY);if(fd<0){fprintf(stderr,"nabuadt: open %s: %s\n",path,strerror(errno));return NULL;}
    size_t cap=4096,n=0;char*b=malloc(cap);if(!b){close(fd);return NULL;}
    for(;;){if(n+1>=cap){cap*=2;char*nb=realloc(b,cap);if(!nb){free(b);close(fd);return NULL;}b=nb;}ssize_t r=read(fd,b+n,cap-n-1);if(r<0){free(b);close(fd);return NULL;}if(r==0)break;n+=r;if(n>65536)break;}
    close(fd);b[n]=0;if(outlen)*outlen=n;return b;
}
static uint64_t parse_u64_trim(const char*s,int*ok){
    while(*s==' '||*s=='\t'||*s=='\r'||*s=='\n')s++;
    char*end=NULL;errno=0;unsigned long long v=strtoull(s,&end,10);
    if(end==s||errno){*ok=0;return 0;}
    while(*end==' '||*end=='\t'||*end=='\r'||*end=='\n')end++;
    if(*end){*ok=0;return 0;}
    *ok=1;return (uint64_t)v;
}

// ---------- ADT tree ----------
typedef struct { char name[32]; uint8_t*data; uint32_t len; int owned; } Prop;
typedef struct Node { Prop*props; uint32_t nprops; struct Node**children; uint32_t nchildren; } Node;
static Node *parse_node(const uint8_t**pp,const uint8_t*end){
    const uint8_t*p=*pp;
    if(p+8>end){fprintf(stderr,"nabuadt: truncated node header\n");return NULL;}
    uint32_t np=le32(p),nc=le32(p+4);p+=8;
    Node*n=calloc(1,sizeof(Node));if(!n)return NULL;n->nprops=np;n->props=calloc(np?np:1,sizeof(Prop));n->nchildren=nc;n->children=calloc(nc?nc:1,sizeof(Node*));
    if(!n->props||!n->children){fprintf(stderr,"nabuadt: oom\n");return NULL;}
    for(uint32_t i=0;i<np;i++){
        if(p+36>end){fprintf(stderr,"nabuadt: truncated prop\n");return NULL;}
        memcpy(n->props[i].name,p,32);uint32_t len=le32(p+32);p+=36;
        uint32_t pad=(len+3)&~3U;
        if(p+pad>end){fprintf(stderr,"nabuadt: truncated prop value\n");return NULL;}
        n->props[i].data=(uint8_t*)p;n->props[i].len=len;n->props[i].owned=0;p+=pad;
    }
    for(uint32_t i=0;i<nc;i++){Node*c=parse_node(&p,end);if(!c)return NULL;n->children[i]=c;}
    *pp=p;return n;
}
static Prop *get_prop(Node*n,const char*name){
    for(uint32_t i=0;i<n->nprops;i++)if(strncmp(n->props[i].name,name,31)==0 && strnlen(n->props[i].name,32)==strlen(name))return &n->props[i];
    return NULL;
}
static int node_is(Node*n,const char*name){Prop*p=get_prop(n,"name");return p&&p->len==strlen(name)+1&&memcmp(p->data,name,p->len)==0;}
static Node *find_child(Node*parent,const char*name){for(uint32_t i=0;i<parent->nchildren;i++)if(node_is(parent->children[i],name))return parent->children[i];return NULL;}
static int patch_prop(Node*n,const char*name,const void*data,uint32_t len){
    Prop*p=get_prop(n,name);if(!p){fprintf(stderr,"nabuadt: missing property %s\n",name);return -1;}
    if(p->len!=len){fprintf(stderr,"nabuadt: property %s length %u != %u\n",name,p->len,len);return -1;}
    memcpy(p->data,data,len);return 0;
}
static int add_prop(Node*n,const char*name,const uint8_t*data,uint32_t len){
    if(get_prop(n,name)){fprintf(stderr,"nabuadt: duplicate property %s\n",name);return -1;}
    if(strlen(name)>=32){fprintf(stderr,"nabuadt: property name too long\n");return -1;}
    Prop*np=realloc(n->props,(n->nprops+1)*sizeof(Prop));if(!np)return -1;n->props=np;
    Prop*p=&n->props[n->nprops++];memset(p,0,sizeof(*p));strcpy(p->name,name);
    p->data=malloc(len?len:1);if(!p->data)return -1;memcpy(p->data,data,len);p->len=len;p->owned=1;return 0;
}
static void free_node(Node*n){
    if(!n)return;
    for(uint32_t i=0;i<n->nprops;i++)if(n->props[i].owned)free(n->props[i].data);
    free(n->props);for(uint32_t i=0;i<n->nchildren;i++)free_node(n->children[i]);free(n->children);free(n);
}
static size_t node_size(Node*n){
    size_t s=8;for(uint32_t i=0;i<n->nprops;i++)s+=36+((n->props[i].len+3)&~3U);
    for(uint32_t i=0;i<n->nchildren;i++)s+=node_size(n->children[i]);
    return s;
}
static void node_write(Node*n,uint8_t**pp){
    uint8_t*p=*pp;put32(p,n->nprops);put32(p+4,n->nchildren);p+=8;
    for(uint32_t i=0;i<n->nprops;i++){
        memcpy(p,n->props[i].name,32);p+=32;put32(p,n->props[i].len);p+=4;
        memcpy(p,n->props[i].data,n->props[i].len);p+=n->props[i].len;uint32_t pad=(-n->props[i].len)&3U;memset(p,0,pad);p+=pad;
    }
    for(uint32_t i=0;i<n->nchildren;i++)node_write(n->children[i],&p);
    *pp=p;
}

// ---------- BT NVM ----------
static int patch_bt_nvm(uint8_t*nvm,uint32_t len,const uint8_t hci[6]){
    if(len<16||nvm[0]!=4||nvm[4]!=2){fprintf(stderr,"nabuadt: bad BT NVM header\n");return -1;}
    uint32_t hlen=(uint32_t)nvm[1]|((uint32_t)nvm[2]<<8)|((uint32_t)nvm[3]<<16);
    uint32_t span=(uint32_t)nvm[5]|((uint32_t)nvm[6]<<8)|((uint32_t)nvm[7]<<16);
    if(hlen!=len-4){fprintf(stderr,"nabuadt: bad BT NVM length %u vs %u\n",hlen,len-4);return -1;}
    uint32_t start=8,end=8+span;if(end>len){fprintf(stderr,"nabuadt: bad BT NVM end\n");return -1;}
    int seen2=0,seen17=0,seen27=0;
    while(start<end){
        if(start+12>end){fprintf(stderr,"nabuadt: truncated BT NVM tag\n");return -1;}
        uint16_t tag=le16(nvm+start),l=le16(nvm+start+2);uint32_t d=start+12;
        if(d+l>end){fprintf(stderr,"nabuadt: BT NVM tag overrun\n");return -1;}
        if(tag==2){if(l!=6){fprintf(stderr,"nabuadt: BT NVM tag2 len %u\n",l);return -1;}memcpy(nvm+d,hci,6);seen2=1;}
        else if(tag==17){if(l!=6){fprintf(stderr,"nabuadt: BT NVM tag17 len %u\n",l);return -1;}nvm[d]&=~0x80;nvm[d+1]=0x11;seen17=1;}
        else if(tag==27){if(l!=9){fprintf(stderr,"nabuadt: BT NVM tag27 len %u\n",l);return -1;}nvm[d]&=~1;seen27=1;}
        start=d+l;
    }
    if(start!=end||!seen2||!seen17||!seen27){fprintf(stderr,"nabuadt: BT NVM tags missing (2=%d 17=%d 27=%d)\n",seen2,seen17,seen27);return -1;}
    return 0;
}

// ---------- RMTFS NRF1 pack ----------
static uint8_t *pack_rmtfs(const uint8_t*data,size_t size,uint32_t*outlen){
    if(size==0||size%PAGE||size>16*1024*1024){fprintf(stderr,"nabuadt: bad rmtfs size %zu\n",size);return NULL;}
    uint32_t pages=(uint32_t)(size/PAGE),count=0;
    for(uint32_t i=0;i<pages;i++){
        const uint8_t *pg=data+i*PAGE; int nz=0;
        for(int j=0;j<PAGE;j++) if(pg[j]){nz=1;break;}
        if(nz) count++;
    }
    size_t total=16+(size_t)count*(4+PAGE);uint8_t*out=malloc(total);if(!out)return NULL;
    memcpy(out,"NRF1",4);put32(out+4,(uint32_t)size);put32(out+8,PAGE);put32(out+12,count);
    size_t pos=16;
    for(uint32_t i=0;i<pages;i++){
        const uint8_t*pg=data+i*PAGE;int nz=0;for(int j=0;j<PAGE;j++)if(pg[j]){nz=1;break;}
        if(!nz)continue;
        put32(out+pos,(uint32_t)(i*PAGE));memcpy(out+pos+4,pg,PAGE);pos+=4+PAGE;
    }
    *outlen=(uint32_t)total;return out;
}

int main(int argc,char**argv){
    if(argc<3){fprintf(stderr,"usage: %s <template.adt> <out.adt> [options]\n",argv[0]);return 64;}
    const char*tpl=argv[1],*outpath=argv[2];
    const char*persist_dir=NULL,*wifi_hex=NULL,*bt_hex=NULL;
    const char*soc_id_file="/sys/devices/soc0/soc_id",*soc_serial_file="/sys/devices/soc0/serial_number";
    const char*rtc_file="/sys/class/rtc/rtc0/since_epoch";
    const char*rmtfs_dir="/dev/block/by-name";
    int ram_gib=0,new_keys=0,skip_rmtfs=0;
    for(int i=3;i<argc;i++){
        if(!strcmp(argv[i],"--persist")&&i+1<argc)persist_dir=argv[++i];
        else if(!strcmp(argv[i],"--wifi-hex")&&i+1<argc)wifi_hex=argv[++i];
        else if(!strcmp(argv[i],"--bt-display-hex")&&i+1<argc)bt_hex=argv[++i];
        else if(!strcmp(argv[i],"--soc-id-file")&&i+1<argc)soc_id_file=argv[++i];
        else if(!strcmp(argv[i],"--soc-serial-file")&&i+1<argc)soc_serial_file=argv[++i];
        else if(!strcmp(argv[i],"--rtc-file")&&i+1<argc)rtc_file=argv[++i];
        else if(!strcmp(argv[i],"--rmtfs-dir")&&i+1<argc)rmtfs_dir=argv[++i];
        else if(!strcmp(argv[i],"--ram-gib")&&i+1<argc)ram_gib=atoi(argv[++i]);
        else if(!strcmp(argv[i],"--new-keys"))new_keys=1;
        else if(!strcmp(argv[i],"--skip-rmtfs"))skip_rmtfs=1;
        else {fprintf(stderr,"nabuadt: unknown option %s\n",argv[i]);return 64;}
    }
    size_t tlen=0;uint8_t*tbuf=read_all(tpl,&tlen);if(!tbuf)return 1;
    const uint8_t*p=tbuf,*end=tbuf+tlen;Node*root=parse_node(&p,end);
    if(!root||p!=end||!node_is(root,"device-tree")){fprintf(stderr,"nabuadt: template parse failed (root=%d consumed=%ld/%zu)\n",root?1:0,(long)(p-tbuf),tlen);return 1;}
    Node*chosen=find_child(root,"chosen"),*wlan=find_child(root,"wlan"),*bt=find_child(root,"nabu-bluetooth"),*modem=find_child(root,"nabu-modem");
    if(!chosen||!wlan||!bt||!modem){fprintf(stderr,"nabuadt: required nodes missing\n");return 1;}
    const char *need[] = {"wlfw-qmi","wlfw-msa","wlfw-board","servreg",NULL};
    for(int ni=0; need[ni]; ni++){
        if(!get_prop(modem,need[ni])){fprintf(stderr,"nabuadt: template modem missing %s\n",need[ni]);return 1;}
    }
    // identity: wifi/bt
    uint8_t wifi[6],btdisp[6],bthci[6];
    if(persist_dir){
        char path[1024];snprintf(path,sizeof(path),"%s/wlan/wlan_mac.bin",persist_dir);
        size_t n=0;char*txt=read_text(path,&n);if(!txt){fprintf(stderr,"nabuadt: cannot read persist Wi-Fi MAC\n");return 1;}
        int found=0;char*line=txt;
        while(line&&*line){
            char*nl=strchr(line,'\n');if(nl)*nl=0;
            char*s=line;while(*s==' '||*s=='\t')s++;
            char*e=s+strlen(s);while(e>s&&(e[-1]=='\r'||e[-1]==' '||e[-1]=='\t'))*--e=0;
            const char*pre[]={"wlan0=","Intf0=","Intf0MacAddress="};
            for(int k=0;k<3;k++){size_t pl=strlen(pre[k]);if(!strncmp(s,pre[k],pl)&&strlen(s+pl)==12){uint8_t m[6];if(parse_hex6(s+pl,m)==0&&valid_mac(m)){memcpy(wifi,m,6);found++;}}}
            line=nl?nl+1:NULL;
        }
        free(txt);
        if(found!=1){fprintf(stderr,"nabuadt: persist wlan_mac.bin parse failed (matches=%d)\n",found);return 1;}
        snprintf(path,sizeof(path),"%s/bluetooth/.bt_nv.bin",persist_dir);
        size_t bn=0;uint8_t*bb=read_all(path,&bn);if(!bb||bn!=6){fprintf(stderr,"nabuadt: persist .bt_nv.bin must be 6 bytes (got %zu)\n",bn);if(bb)free(bb);return 1;}
        memcpy(btdisp,bb,6);free(bb);if(!valid_mac(btdisp)){fprintf(stderr,"nabuadt: invalid BT MAC in persist\n");return 1;}
    } else {
        if(!wifi_hex||!bt_hex){fprintf(stderr,"nabuadt: need --persist or --wifi-hex/--bt-display-hex\n");return 1;}
        if(parse_hex6(wifi_hex,wifi)||!valid_mac(wifi)){fprintf(stderr,"nabuadt: invalid wifi hex\n");return 1;}
        if(parse_hex6(bt_hex,btdisp)||!valid_mac(btdisp)){fprintf(stderr,"nabuadt: invalid bt hex\n");return 1;}
    }
    for(int i=0;i<6;i++)bthci[i]=btdisp[5-i];
    // identity: SoC
    size_t sn=0;char*st=read_text(soc_id_file,&sn);if(!st){fprintf(stderr,"nabuadt: cannot read SoC id\n");return 1;}
    int ok=0;uint64_t soc_id=parse_u64_trim(st,&ok);free(st);if(!ok||soc_id!=339){fprintf(stderr,"nabuadt: unexpected SoC id %llu (need 339)\n",(unsigned long long)soc_id);return 1;}
    st=read_text(soc_serial_file,&sn);if(!st){fprintf(stderr,"nabuadt: cannot read SoC serial\n");return 1;}
    ok=0;uint64_t serial=parse_u64_trim(st,&ok);free(st);if(!ok||serial==0){fprintf(stderr,"nabuadt: bad SoC serial\n");return 1;}
    char name[128];snprintf(name,sizeof(name),"nabu-platform://soc/%llu/serial/%llu",(unsigned long long)soc_id,(unsigned long long)serial);
    uint8_t uuid[16];uuid5_url(name,uuid);char uuid_str[37];format_uuid(uuid,uuid_str);char usb_str[41];usb_serial_from_uuid(uuid,usb_str);
    char compat[32];memset(compat,0,32);char label[32];snprintf(label,sizeof(label),"NABU%llX",(unsigned long long)serial);memcpy(compat,label,strnlen(label,31));
    // identity: RTC offset
    uint64_t rtc_off=0;int rtc_ok=0;size_t rn=0;char*rt=read_text(rtc_file,&rn);
    if(rt){int rok=0;uint64_t raw=parse_u64_trim(rt,&rok);free(rt);if(rok){time_t now=time(NULL);int64_t off=(int64_t)now-(int64_t)raw;if(off<0)off=0;rtc_off=(uint64_t)off;rtc_ok=1;}}
    // RAM
    if(ram_gib<=0){
        FILE*f=fopen("/proc/meminfo","r");long long kb=0;if(f){char line[256];while(fgets(line,sizeof(line),f)){if(sscanf(line,"MemTotal: %lld kB",&kb)==1)break;}fclose(f);}
        if(kb>=10LL*1024*1024)ram_gib=12;else if(kb>=7LL*1024*1024)ram_gib=8;else ram_gib=6;
    }
    // patch properties
    uint8_t seed[64];if(read_random(seed,64)){fprintf(stderr,"nabuadt: urandom failed\n");return 1;}
    if(patch_prop(chosen,"random-seed",seed,64))return 1;
    if(patch_prop(chosen,"mac-address-wifi0",wifi,6))return 1;
    if(patch_prop(wlan,"local-mac-address",wifi,6))return 1;
    if(patch_prop(chosen,"mac-address-bluetooth0",btdisp,6))return 1;
    if(patch_prop(bt,"address-hci",bthci,6))return 1;
    Prop*nvm=get_prop(bt,"nvm");if(!nvm){fprintf(stderr,"nabuadt: no BT nvm\n");return 1;}
    if(patch_bt_nvm(nvm->data,nvm->len,bthci))return 1;
    if(patch_prop(chosen,"nabu-platform-uuid",uuid_str,37))return 1;
    if(patch_prop(chosen,"nabu-usb-serial",usb_str,41))return 1;
    if(patch_prop(root,"serial-number",compat,32))return 1;
    uint8_t offb[8];put64(offb,rtc_off);if(patch_prop(chosen,"nabu-rtc-offset",offb,8))return 1;
    uint64_t mem=(uint64_t)ram_gib<<30;uint8_t memb[8];put64(memb,mem);if(patch_prop(chosen,"darwinboot-memory-size",memb,8))return 1;
    if(new_keys){
        uint8_t k1[16],k2[16];if(read_random(k1,16)||read_random(k2,16)){fprintf(stderr,"nabuadt: urandom failed\n");return 1;}
        if(patch_prop(chosen,"nabu-image4-nonce-key",k1,16))return 1;
        if(patch_prop(chosen,"nabu-fairplay-local-key",k2,16))return 1;
    }
    // rmtfs
    const char*parts[]={"modemst1","modemst2","fsg","fsc"};
    size_t rmtfs_bytes[4]={0,0,0,0};
    if(!skip_rmtfs){
        for(int i=0;i<4;i++){
            char path[1024];snprintf(path,sizeof(path),"%s/%s",rmtfs_dir,parts[i]);
            size_t n=0;uint8_t*b=read_all(path,&n);if(!b){fprintf(stderr,"nabuadt: cannot read rmtfs %s\n",path);return 1;}
            uint32_t plen=0;uint8_t*packed=pack_rmtfs(b,n,&plen);free(b);if(!packed){fprintf(stderr,"nabuadt: rmtfs pack failed %s\n",path);return 1;}
            char pname[32];snprintf(pname,sizeof(pname),"rmtfs-%s",parts[i]);
            if(add_prop(modem,pname,packed,plen)){free(packed);fprintf(stderr,"nabuadt: add %s failed\n",pname);return 1;}
            rmtfs_bytes[i]=plen;free(packed);
        }
    }
    size_t outsz=node_size(root);if(outsz>MAX_ADT){fprintf(stderr,"nabuadt: ADT too large %zu > %d\n",outsz,MAX_ADT);return 1;}
    uint8_t*out=malloc(outsz);if(!out){fprintf(stderr,"nabuadt: oom\n");return 1;}
    uint8_t*w=out;node_write(root,&w);
    int fd=open(outpath,O_WRONLY|O_CREAT|O_TRUNC,0644);if(fd<0){fprintf(stderr,"nabuadt: open out: %s\n",strerror(errno));return 1;}
    size_t done=0;while(done<outsz){ssize_t r=write(fd,out+done,outsz-done);if(r<=0){fprintf(stderr,"nabuadt: write out failed\n");close(fd);return 1;}done+=r;}
    fsync(fd);close(fd);
    fprintf(stderr,"nabuadt: wifi=%02x:%02x:%02x:%02x:%02x:%02x bt_display=%02x:%02x:%02x:%02x:%02x:%02x bt_hci=%02x:%02x:%02x:%02x:%02x:%02x\n",
        wifi[0],wifi[1],wifi[2],wifi[3],wifi[4],wifi[5],btdisp[0],btdisp[1],btdisp[2],btdisp[3],btdisp[4],btdisp[5],bthci[0],bthci[1],bthci[2],bthci[3],bthci[4],bthci[5]);
    fprintf(stderr,"nabuadt: soc=%llu serial=%llu platform_uuid=%s usb_serial=%s\n",(unsigned long long)soc_id,(unsigned long long)serial,uuid_str,usb_str);
    fprintf(stderr,"nabuadt: rtc_offset=%llu (rtc_file=%s) ram=%d GiB keys=%s\n",(unsigned long long)rtc_off,rtc_ok?"ok":"missing",ram_gib,new_keys?"new":"preserved");
    fprintf(stderr,"nabuadt: rmtfs=%zu/%zu/%zu/%zu bytes, ADT=%zu bytes -> %s\n",rmtfs_bytes[0],rmtfs_bytes[1],rmtfs_bytes[2],rmtfs_bytes[3],outsz,outpath);
    free(out);free_node(root);free(tbuf);return 0;
}
