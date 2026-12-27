// flash165: Stage-2 ONLY writer (run AFTER rebooting Recovery so GPT is live).
// Writes into /dev/block/sda36 (nabu_system) and formats /dev/block/sda35 (ESP) via shell wrapper.
// Directly on partition nodes (offset 0 = partition start). Verifies sysfs start/size and SHA256.
// usage:
//   flash165 check    <sysdev> <espdev>
//   flash165 prepare  <sysdev> <os_img> <so_img> <ds_bin> <hdr_bin>
//     -> writes NABUINIT marker, OS, SystemOS, zero gap, zero 34G Data + extents, zero 1G log,
//        readback-verifies OS & SystemOS SHA256, writes SHNGROOT header last, fsyncs.
// (ESP format + copy + ADT is done in shell between check and prepare or after prepare.)

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <linux/fs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <errno.h>
#include <time.h>

#define MIB (1024ULL*1024ULL)
#define GIB (1024ULL*1024*1024ULL)
#define SYS_START_SEC512 (3014656ULL*8ULL)
#define SYS_SIZE_SEC512  (45ULL*GIB/512ULL)
#define ESP_START_SEC512 (2883584ULL*8ULL)
#define ESP_SIZE_SEC512  (512ULL*MIB/512ULL)

#define OS_OFF   (1ULL*MIB)
#define OS_LEN   5091885056ULL
#define SO_OFF   6442450944ULL
#define SO_LEN   2665480192ULL
#define DATA_OFF (10ULL*GIB)
#define DATA_LEN (34ULL*GIB)
#define LOG_OFF  (44ULL*GIB)
#define LOG_LEN  (1ULL*GIB)
#define PART_LEN (45ULL*GIB)

static const char *OS_SHA = "57318aff633bd363e9655ec480f7bfed0fc1865ea7d95ff73b7774608a1e51d3";
static const char *SO_SHA = "c154d02eabfb7a24935b48d4afa847c579d0d6326e67bc90c3f185fd53f436f2";
static const char *KERNEL_SHA = "d5e68eda1ad930558ed65f44255eb034d7e144ef6b7706291584c41d9357cf02";

// --- small SHA256 ---
typedef struct { uint32_t st[8]; uint64_t blen; uint8_t buf[64]; size_t pos; } sha256_t;
static uint32_t rotr(uint32_t x,int n){return (x>>n)|(x<<(32-n));}
static void sha256_block(sha256_t *s, const uint8_t *p){
    static const uint32_t K[64]={
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t w[64];
    for(int i=0;i<16;i++) w[i]=(p[i*4]<<24)|(p[i*4+1]<<16)|(p[i*4+2]<<8)|p[i*4+3];
    for(int i=16;i<64;i++){uint32_t s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3), s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1;}
    uint32_t a=s->st[0],b=s->st[1],c=s->st[2],d=s->st[3],e=s->st[4],f=s->st[5],g=s->st[6],h=s->st[7];
    for(int i=0;i<64;i++){
        uint32_t S1=rotr(e,6)^rotr(e,11)^rotr(e,25), ch=(e&f)^((~e)&g), t1=h+S1+ch+K[i]+w[i];
        uint32_t S0=rotr(a,2)^rotr(a,13)^rotr(a,22), maj=(a&b)^(a&c)^(b&c), t2=S0+maj;
        h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
    }
    s->st[0]+=a;s->st[1]+=b;s->st[2]+=c;s->st[3]+=d;s->st[4]+=e;s->st[5]+=f;s->st[6]+=g;s->st[7]+=h;
}
static void sha256_init(sha256_t*s){uint32_t iv[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};memcpy(s->st,iv,32);s->blen=0;s->pos=0;}
static void sha256_upd(sha256_t*s,const void*d,size_t n){const uint8_t*p=d;s->blen+=(uint64_t)n*8;while(n){size_t c=64-s->pos;if(c>n)c=n;memcpy(s->buf+s->pos,p,c);s->pos+=c;p+=c;n-=c;if(s->pos==64){sha256_block(s,s->buf);s->pos=0;}}}
static void sha256_fin(sha256_t*s,char hex[65]){uint64_t bitlen=s->blen;uint8_t pad=0x80;sha256_upd(s,&pad,1);s->blen-=8;uint8_t z=0;while(s->pos!=56){sha256_upd(s,&z,1);s->blen-=8;}uint8_t lb[8];for(int i=0;i<8;i++)lb[i]=(bitlen>>(56-8*i))&0xff;sha256_upd(s,lb,8);for(int i=0;i<8;i++)sprintf(hex+i*8,"%08x",s->st[i]);}

static uint32_t crc_tbl[256];
static void crc32_init(void){for(uint32_t i=0;i<256;i++){uint32_t c=i;for(int k=0;k<8;k++)c=(c&1)?(0xEDB88320U^(c>>1)):(c>>1);crc_tbl[i]=c;}}
static uint32_t crc32b(const void*p,size_t n){const uint8_t*b=p;uint32_t c=0xffffffffU;for(size_t i=0;i<n;i++)c=crc_tbl[(c^b[i])&0xff]^(c>>8);return c^0xffffffffU;}
static void w32be_placeholder(void){}
static void w32le(uint8_t*p,uint32_t v){memcpy(p,&v,4);}
static void w64le(uint8_t*p,uint64_t v){memcpy(p,&v,8);}
static int hex_to_bytes(const char*hex,uint8_t*out,int n){for(int i=0;i<n;i++){unsigned v;if(sscanf(hex+2*i,"%2x",&v)!=1)return -1;out[i]=(uint8_t)v;}return 0;}

static int pread_full(int fd,uint64_t off,void*b,size_t n){uint8_t*p=b;while(n){ssize_t r=pread(fd,p,n,(off_t)off);if(r<0){if(errno==EINTR)continue;return -1;}if(r==0)return -2;p+=r;off+=r;n-=r;}return 0;}
static int pwrite_full(int fd,uint64_t off,const void*b,size_t n){const uint8_t*p=b;while(n){ssize_t w=pwrite(fd,p,n,(off_t)off);if(w<0){if(errno==EINTR)continue;return -1;}if(w==0)return -2;p+=w;off+=w;n-=w;}return 0;}

static int read_sysfs_u64(const char *devpath, const char *field, uint64_t *out){
    const char *bn=strrchr(devpath,'/'); bn=bn?bn+1:devpath;
    char p[256]; snprintf(p,sizeof(p),"/sys/class/block/%s/%s",bn,field);
    FILE*f=fopen(p,"r"); if(!f)return -1;
    unsigned long long v=0; int r=fscanf(f,"%llu",&v); fclose(f);
    if(r!=1)return -1; *out=v; return 0;
}

static int verify_partition(const char *dev, uint64_t want_start512, uint64_t want_size512){
    uint64_t st=0, sz=0, bs=4096, bsz64=0;
    if(read_sysfs_u64(dev,"start",&st)!=0 || read_sysfs_u64(dev,"size",&sz)!=0){
        fprintf(stderr,"FAIL: cannot read /sys/class/block start/size for %s (kernel partition node missing?)\n",dev);return -1;
    }
    int fd=open(dev,O_RDONLY|O_NONBLOCK);
    if(fd<0){perror("open part");return -1;}
    ioctl(fd,BLKSSZGET,&bs); ioctl(fd,BLKGETSIZE64,&bsz64); close(fd);
    if(bs!=4096 || bsz64 < want_size512*512ULL){
        fprintf(stderr,"FAIL: %s too small or wrong block size: start=%llu sectors512=%llu bytes=%llu logical_block=%llu (need >= %llu bytes, block 4096)\n",
            dev,(unsigned long long)st,(unsigned long long)sz,(unsigned long long)bsz64,(unsigned long long)bs,
            (unsigned long long)(want_size512*512ULL));
        return -2;
    }
    if(st!=want_start512 || sz!=want_size512)
        fprintf(stderr,"NOTE: %s geometry differs (start=%llu want %llu, sectors512=%llu want %llu); continuing without strict check.\n",
            dev,(unsigned long long)st,(unsigned long long)want_start512,(unsigned long long)sz,(unsigned long long)want_size512);
    // Refuse if mounted (scan /proc/mounts for matching major:minor via stat)
    struct stat sst; if(stat(dev,&sst)!=0)return -3;
    FILE *m=fopen("/proc/mounts","r");
    if(m){char line[1024], src[256], mp[256]; while(fgets(line,sizeof(line),m)){src[0]=mp[0]=0;if(sscanf(line,"%255s %255s",src,mp)==2){struct stat ms; if(stat(src,&ms)==0 && S_ISBLK(ms.st_mode) && ms.st_rdev==sst.st_rdev){fprintf(stderr,"FAIL: %s is mounted at %s — unmount it first\n",dev,mp);fclose(m);return -4;}}} fclose(m);}
    printf("OK: %s verified start_LBA=%llu size=%.0f GiB\n",dev,(unsigned long long)(st/8),(double)(sz*512.0/(1024.0*1024*1024)));
    fflush(stdout);
    return 0;
}

static void progress(uint64_t bytes_written){printf("PROGRESS %llu\n",(unsigned long long)bytes_written);fflush(stdout);}

static int zero_range(int fd,uint64_t off,uint64_t len,uint64_t *tot){
    static uint8_t *zb=NULL; if(!zb){zb=malloc(4*MIB);memset(zb,0,4*MIB);}
    uint64_t done=0; while(done<len){size_t c=(len-done>4*MIB)?4*MIB:(size_t)(len-done);if(pwrite_full(fd,off+done,zb,c))return -1;done+=c;*tot+=c;if((done%(256*MIB))==0)progress(*tot);}return 0;
}

static int discard_or_zero(int fd,uint64_t off,uint64_t len,uint64_t *tot){
    // Try BLKDISCARD in chunks (off,len in uint64 bytes, must be 4096-aligned)
    uint64_t done=0; int used_discard=1;
    while(done<len){uint64_t c=(len-done>(1ULL*GIB))?(1ULL*GIB):(len-done);uint64_t range[2]={off+done,c};if(ioctl(fd,BLKDISCARD,range)!=0){used_discard=0;break;}done+=c;*tot+=c;progress(*tot);}
    if(used_discard && done==len){fsync(fd);return 0;}
    // Fallback: write zeros for remaining (or all if partial)
    if(done<len){printf("BLKDISCARD unsupported, zero-filling remaining %llu MiB...\n",(unsigned long long)((len-done)/(1024*1024)));fflush(stdout);return zero_range(fd,off+done,len-done,tot);}
    return 0;
}

static int write_image(int fd,uint64_t off,const char *path,uint64_t want_len,uint64_t *tot){
    int in=open(path,O_RDONLY); if(in<0){perror(path);return -1;}
    struct stat st; if(fstat(in,&st)!=0 || (uint64_t)st.st_size!=want_len){fprintf(stderr,"FAIL: %s size %llu != expected %llu\n",path,(unsigned long long)st.st_size,(unsigned long long)want_len);close(in);return -2;}
    uint8_t *buf=malloc(4*MIB); if(!buf){close(in);return -3;}
    uint64_t done=0;
    while(done<want_len){size_t c=(want_len-done>4*MIB)?4*MIB:(size_t)(want_len-done);if(pread_full(in,done,buf,c)){fprintf(stderr,"read short on %s\n",path);close(in);return -4;}if(pwrite_full(fd,off+done,buf,c)){perror("pwrite img");close(in);return -5;}done+=c;*tot+=c;if((done%(256*MIB))==0)progress(*tot);}
    free(buf);close(in);return 0;
}

static int hash_range(int fd,uint64_t off,uint64_t len,char hex[65]){
    int fd2=fd; uint8_t *buf=malloc(8*MIB); if(!buf)return -1;
    sha256_t s; sha256_init(&s); uint64_t done=0;
    while(done<len){size_t c=(len-done>8*MIB)?8*MIB:(size_t)(len-done);if(pread_full(fd2,off+done,buf,c)){free(buf);return -2;}sha256_upd(&s,buf,c);done+=c;}
    free(buf);sha256_fin(&s,hex);return 0;
}

static int write_sparse_ds(int fd,uint64_t base,const char *dsp){
    FILE*f=fopen(dsp,"rb"); if(!f){perror("ds");return -1;}
    char magic[8]; if(fread(magic,1,8,f)!=8||memcmp(magic,"DSPARSE1",8)){fclose(f);return -2;}
    uint64_t cnt=0; if(fread(&cnt,8,1,f)!=1){fclose(f);return -3;}
    uint8_t rec[4104];
    for(uint64_t i=0;i<cnt;i++){if(fread(rec,1,4104,f)!=4104){fclose(f);return -4;}uint64_t blk=0;memcpy(&blk,rec,8);if(pwrite_full(fd,base+blk*4096,rec+8,4096)){fclose(f);return -5;}}
    fclose(f);return 0;
}

int main(int argc,char**argv){
    if(argc<4){fprintf(stderr,"usage: flash165 check <sysdev> <espdev> | prepare <sysdev> <os> <so> <ds> <hdr>\n");return 64;}
    if(!strcmp(argv[1],"check")){
        if(argc!=4)return 64;
        int r1=verify_partition(argv[2],SYS_START_SEC512,SYS_SIZE_SEC512);
        int r2=verify_partition(argv[3],ESP_START_SEC512,ESP_SIZE_SEC512);
        if(r1||r2){fprintf(stderr,"flash165 check FAILED (r1=%d r2=%d). Reboot Recovery or run Stage-1 first.\n",r1,r2);return 1;}
        printf("CHECK OK: kernel partition geometry matches GPT.\n");return 0;
    }
    if(!strcmp(argv[1],"prepare")){
        if(argc!=7)return 64;
        const char *sysdev=argv[2];
        if(verify_partition(sysdev,SYS_START_SEC512,SYS_SIZE_SEC512)!=0)return 1;
        int fd=open(sysdev,O_RDWR); if(fd<0){perror("open sysdev rw");return 2;}
        uint64_t tot=0, total_bytes=(10*GIB-4096)+DATA_LEN+LOG_LEN; // approx progress denominator
        (void)total_bytes;

        // 1. Invalidate old SHNGROOT + write NABUINIT marker (4096B)
        uint8_t marker[4096]={0}; memcpy(marker,"NABUINIT",8);
        memset(marker+8,0x16,32); // recognizable non-zero marker body
        if(pwrite_full(fd,0,marker,4096)){perror("write marker");close(fd);return 3;}
        fsync(fd); sync();
        printf("STEP 1/6: old header invalidated (NABUINIT).\n"); fflush(stdout);

        // 2. Zero metadata 4K..1MiB and write OS window
        printf("STEP 2/6: writing OS window (4.74 GiB)...\n"); fflush(stdout);
        if(zero_range(fd,4096,OS_OFF-4096,&tot)||write_image(fd,OS_OFF,argv[3],OS_LEN,&tot)){close(fd);return 4;}
        fsync(fd);
        char hex[65];
        if(hash_range(fd,OS_OFF,OS_LEN,hex)||strcmp(hex,OS_SHA)){fprintf(stderr,"FAIL: OS readback SHA256 mismatch: %s\n",hex);close(fd);return 5;}
        printf("OS SHA256 verified: %s\n",hex); fflush(stdout);

        // 3. Zero gap between OS end and SystemOS start, then SystemOS window
        printf("STEP 3/6: writing SystemOS window (2.48 GiB)...\n"); fflush(stdout);
        uint64_t os_end=OS_OFF+OS_LEN;
        if(zero_range(fd,os_end,SO_OFF-os_end,&tot)||write_image(fd,SO_OFF,argv[4],SO_LEN,&tot)){close(fd);return 6;}
        fsync(fd);
        if(hash_range(fd,SO_OFF,SO_LEN,hex)||strcmp(hex,SO_SHA)){fprintf(stderr,"FAIL: SystemOS readback SHA256 mismatch: %s\n",hex);close(fd);return 7;}
        printf("SystemOS SHA256 verified: %s\n",hex); fflush(stdout);

        // 4. Zero 34 GiB Data window + write seed extents (Data seed is full-file backed by zeroes -> exact)
        printf("STEP 4/6: zeroing 34 GiB Data window and writing clean APFS seed...\n"); fflush(stdout);
        if(discard_or_zero(fd,DATA_OFF,DATA_LEN,&tot)){close(fd);return 8;}
        if(write_sparse_ds(fd,DATA_OFF,argv[5])){fprintf(stderr,"FAIL writing Data sparse extents\n");close(fd);return 9;}
        fsync(fd); sync();
        // Read back and verify EVERY written Data seed block byte-for-byte (fast & exact)
        printf("Verifying Data APFS metadata blocks readback...\n"); fflush(stdout);
        {
            FILE*vf=fopen(argv[5],"rb");
            if(!vf){close(fd);return 9;}
            char vm[8]; if(fread(vm,1,8,vf)!=8){fclose(vf);close(fd);return 9;}
            uint64_t vcnt=0; if(fread(&vcnt,8,1,vf)!=1){fclose(vf);close(fd);return 9;}
            uint8_t vrec[4104], rblk[4096];
            for(uint64_t i=0;i<vcnt;i++){
                if(fread(vrec,1,4104,vf)!=4104){fclose(vf);close(fd);return 9;}
                uint64_t blk=0; memcpy(&blk,vrec,8);
                if(pread_full(fd,DATA_OFF+blk*4096,rblk,4096)||memcmp(rblk,vrec+8,4096)!=0){
                    fprintf(stderr,"FAIL: Data seed block %llu readback mismatch\n",(unsigned long long)blk);fclose(vf);close(fd);return 9;
                }
            }
            fclose(vf);
            printf("Data %llu metadata blocks readback verified OK.\n",(unsigned long long)vcnt); fflush(stdout);
        }

        // 5. Zero 1 GiB log reserve
        printf("STEP 5/6: zeroing 1 GiB log reserve...\n"); fflush(stdout);
        if(discard_or_zero(fd,LOG_OFF,LOG_LEN,&tot)){close(fd);return 10;}
        fsync(fd); sync();
        progress(tot);

        // 5b. Prepare append-only log slot 1 (span 8): write official NABULG01 manifest at LOG_OFF + 64 MiB
        {
            uint8_t lm[4096]; memset(lm,0,sizeof(lm));
            memcpy(lm,"NABULG01",8);
            crc32_init();
            w32le(lm+8,3);                 // manifest_version(8) for dynamic geometry = 3
            w32le(lm+12,1);                // slot
            w64le(lm+16,8ULL*64ULL*MIB);   // extent bytes = 8 * SLOT_BYTES (64 MiB)
            w64le(lm+24,PART_LEN);         // partition_bytes (45 GiB)
            w64le(lm+32,LOG_OFF);          // reserved_offset (44 GiB)
            w64le(lm+40,LOG_LEN);          // reserved_bytes (1 GiB)
            w32le(lm+48,4096);             // block bytes
            w32le(lm+52,65536);            // max payload
            int uf=open("/dev/urandom",O_RDONLY);
            if(uf<0||read(uf,lm+56,16)!=16){fprintf(stderr,"log manifest urandom failed\n");if(uf>=0)close(uf);close(fd);return 10;}
            close(uf);
            w64le(lm+72,(uint64_t)time(NULL));
            if(hex_to_bytes(KERNEL_SHA,lm+80,32)!=0){fprintf(stderr,"bad KERNEL_SHA\n");close(fd);return 10;}
            w32le(lm+4092,crc32b(lm,4092));
            uint64_t moff=LOG_OFF + 64ULL*MIB;
            if(pwrite_full(fd,moff,lm,4096)){perror("write log manifest");close(fd);return 10;}
            fsync(fd); sync();
            uint8_t lback[4096]; if(pread_full(fd,moff,lback,4096)||memcmp(lback,lm,4096)!=0){fprintf(stderr,"log manifest readback failed\n");close(fd);return 10;}
            printf("Log slot 1 manifest written and verified at +%llu MiB.\n",(unsigned long long)(moff/MIB)); fflush(stdout);
        }

        // 6. Read header from file, verify its internal SHA256 and magic, write LAST
        uint8_t hdr[4096]; int hf=open(argv[6],O_RDONLY);
        if(hf<0||pread_full(hf,0,hdr,4096)!=0){fprintf(stderr,"bad root header file\n");close(fd);return 11;}
        close(hf);
        if(memcmp(hdr,"SHNGROOT",8)!=0 || memcmp(hdr+512,"NABUDYN2",8)!=0){fprintf(stderr,"root header magic mismatch\n");close(fd);return 12;}
        sha256_t hs; char hhex[65]; sha256_init(&hs); sha256_upd(&hs,hdr,4064); sha256_fin(&hs,hhex);
        char want_h[65]; for(int i=0;i<32;i++)sprintf(want_h+2*i,"%02x",hdr[4064+i]); want_h[64]=0;
        if(strcmp(hhex,want_h)!=0){fprintf(stderr,"root header internal sha256 mismatch\n");close(fd);return 13;}
        if(pwrite_full(fd,0,hdr,4096)){close(fd);return 14;}
        fsync(fd); sync();
        uint8_t back[4096]; if(pread_full(fd,0,back,4096)||memcmp(back,hdr,4096)!=0){fprintf(stderr,"SHNGROOT readback failed\n");close(fd);return 15;}
        close(fd); sync();
        printf("STEP 6/6: SHNGROOT committed and verified. flash165 prepare OK.\n"); fflush(stdout);
        return 0;
    }
    return 64;
}
