// part165: Stage-1 partition editor for nabu LUN0.
// Layout (Scheme B-256):
//   #31 nabu_esp     : LBA 2883584..2949119   (256 MiB @ 11 GiB)
//   #32 nabu_system  : LBA 2949120..14745599  (45 GiB exact)
//   #33 userdata     : from 14745600 (fresh) or preserved in place (fix/apply)
// Slots #1..#30 are never modified. All writes are GPT only; no data/FS is touched.
// usage:
//   part165 check <disk>
//   part165 apply <disk>   (full stage-1; preserves an existing slot-33 userdata entry)
//   part165 fix   <disk>   (minimal: only updates slots #31/#32; slot #33 and all others byte-identical)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <linux/fs.h>
#include <errno.h>

#define SEC 4096ULL
#define GIB (1024ULL*1024*1024)
#define MIB (1024ULL*1024)
#define ESZ 128

static uint32_t crc_t[256];
static void crc_init(void){for(uint32_t i=0;i<256;i++){uint32_t c=i;for(int k=0;k<8;k++)c=(c&1)?(0xEDB88320U^(c>>1)):(c>>1);crc_t[i]=c;}}
static uint32_t crc32b(const void*p,size_t n){const uint8_t*b=p;uint32_t c=0xffffffffU;for(size_t i=0;i<n;i++)c=crc_t[(c^b[i])&0xff]^(c>>8);return c^0xffffffffU;}
static uint64_t r64(const uint8_t*p){uint64_t v;memcpy(&v,p,8);return v;}
static void w64(uint8_t*p,uint64_t v){memcpy(p,&v,8);}
static uint32_t r32(const uint8_t*p){uint32_t v;memcpy(&v,p,4);return v;}
static void w32(uint8_t*p,uint32_t v){memcpy(p,&v,4);}
static int pread_full(int fd,uint64_t off,void*b,size_t n){uint8_t*p=b;while(n){ssize_t r=pread(fd,p,n,(off_t)off);if(r<=0)return -1;p+=r;off+=r;n-=r;}return 0;}
static int pwrite_full(int fd,uint64_t off,const void*b,size_t n){const uint8_t*p=b;while(n){ssize_t w=pwrite(fd,p,n,(off_t)off);if(w<=0)return -1;p+=w;off+=w;n-=w;}return 0;}
static const uint8_t LINUX_FS[16]={0xaf,0x3d,0xc6,0x0f,0x83,0x84,0x72,0x47,0x8e,0x79,0x3d,0x69,0xd8,0x47,0x7d,0xe4};
static const uint8_t EFI_SYS[16]={0x28,0x73,0x2a,0xc1,0x1f,0xf8,0xd2,0x11,0xba,0x4b,0x00,0xa0,0xc9,0x3e,0xc9,0x3b};

static void entry_name(const uint8_t *e, char *name, int n){
    for(int k=0;k<n-1 && k<36;k++) name[k]=(char)e[56+2*k];
    name[n-1]=0;
}
static int entry_empty(const uint8_t *e, uint32_t esz){
    for(uint32_t k=0;k<esz;k++) if(e[k]) return 0;
    return 1;
}
static void make_entry(uint8_t *e, uint32_t esz, const uint8_t *type, const char *name,
                       uint64_t s, uint64_t en, const uint8_t *guid){
    memset(e,0,esz);
    memcpy(e,type,16);
    if(guid) memcpy(e+16,guid,16);
    else {
        int u=open("/dev/urandom",O_RDONLY);
        if(u>=0){ssize_t r=read(u,e+16,16);(void)r;close(u);}
        e[26]=(e[26]&0x3f)|0x40; e[32]=(e[32]&0x3f)|0x80;
    }
    w64(e+32,s); w64(e+40,en); w64(e+48,0);
    for(int j=0;name[j];j++){ e[56+2*j]=(uint8_t)name[j]; e[57+2*j]=0; }
}

int main(int argc,char**argv){
    crc_init();
    if(argc<3){fprintf(stderr,"usage: part165 check|apply|fix <disk>\n");return 64;}
    int is_check=!strcmp(argv[1],"check");
    int is_fix=!strcmp(argv[1],"fix");
    int is_apply=!strcmp(argv[1],"apply");
    if(!is_check && !is_fix && !is_apply){fprintf(stderr,"unknown mode\n");return 64;}
    int fd=open(argv[2], is_check?O_RDONLY:O_RDWR);
    if(fd<0){perror("open");return 1;}
    uint64_t bytes=0;
    if(ioctl(fd,BLKGETSIZE64,&bytes)!=0){perror("BLKGETSIZE64");close(fd);return 1;}
    uint64_t total=bytes/SEC;
    uint8_t hdr0[SEC];
    if(pread_full(fd,SEC,hdr0,SEC)){perror("pread hdr");return 1;}
    if(memcmp(hdr0,"EFI PART",8)!=0){fprintf(stderr,"no EFI PART at LBA1\n");return 2;}
    uint32_t hdr_count=r32(hdr0+80), esz=r32(hdr0+84);
    if(hdr_count<64||hdr_count>128||esz!=128){fprintf(stderr,"unsupported GPT geometry %u/%u\n",hdr_count,esz);return 3;}
    size_t win_sz=2*SEC+hdr_count*esz;
    uint8_t *buf=calloc(1,win_sz);
    if(!buf||pread_full(fd,0,buf,win_sz)){perror("pread table");return 1;}
    uint8_t *ph=buf+SEC, *ents=buf+2*SEC;
    uint8_t h[92]; memcpy(h,ph,92); uint32_t want_hcrc=r32(h+16); memset(h+16,0,4);
    if(crc32b(h,92)!=want_hcrc){fprintf(stderr,"primary GPT header CRC mismatch\n");return 4;}
    if(crc32b(ents,hdr_count*esz)!=r32(ph+88)){fprintf(stderr,"primary GPT table CRC mismatch\n");return 4;}

    uint64_t last_usable=r64(ph+48);
    if(last_usable > total-1-5) last_usable=total-1-5;
    uint64_t tail_aligned=(last_usable/256ULL)*256ULL - 1ULL; // 1 MiB aligned end

    // New geometry: ESP 256 MiB, system 45 GiB exact
    const uint64_t es_s=2883584ULL, es_e=2949119ULL;
    const uint64_t sy_s=2949120ULL, sy_e=14745599ULL;
    if(sy_e>=tail_aligned){fprintf(stderr,"disk too small\n");return 5;}

    // Existing slot #33 userdata (index 32)
    uint8_t saved_ud[128]; memset(saved_ud,0,sizeof(saved_ud));
    int have_slot33_ud=0;
    uint64_t ud_s=14745600ULL, ud_e=tail_aligned;
    if(hdr_count>32 && !entry_empty(ents+32*esz,esz)){
        char nm[40]; entry_name(ents+32*esz,nm,sizeof(nm));
        if(strcmp(nm,"userdata")==0){
            uint64_t s=r64(ents+32*esz+32), en=r64(ents+32*esz+40);
            if(s<=sy_e || en>tail_aligned || en<s){
                fprintf(stderr,"ABORT safety: existing slot #33 userdata LBA %llu..%llu overlaps new system (ends %llu) or exceeds disk.\n",
                    (unsigned long long)s,(unsigned long long)en,(unsigned long long)sy_e);
                return 6;
            }
            memcpy(saved_ud,ents+32*esz,128);
            have_slot33_ud=1;
            ud_s=s; ud_e=en;
            printf("Preserving existing slot #33 userdata: LBA %llu..%llu\n",
                (unsigned long long)ud_s,(unsigned long long)ud_e);
        }
    }

    // Protect slots #1..#30: refuse if ANY overlaps target ranges (ESP, system, userdata)
    for(uint32_t i=0;i<30 && i<hdr_count;i++){
        uint8_t *e=ents+i*esz;
        if(entry_empty(e,esz)) continue;
        char nm[40]; entry_name(e,nm,sizeof(nm));
        uint64_t s=r64(e+32), en=r64(e+40);
        int ov=(s<=es_e&&en>=es_s)||(s<=sy_e&&en>=sy_s)||(s<=ud_e&&en>=ud_s);
        if(ov){fprintf(stderr,"ABORT safety: protected slot #%u '%s' (LBA %llu..%llu) overlaps target! Nothing written.\n",
            i+1,nm,(unsigned long long)s,(unsigned long long)en);return 6;}
    }

    // Save any existing userdata GUID (for fresh userdata creation)
    uint8_t ud_guid[16]={0}; int have_ud_guid=0;
    for(uint32_t i=0;i<hdr_count;i++){
        uint8_t *e=ents+i*esz; if(entry_empty(e,esz)) continue;
        char nm[40]; entry_name(e,nm,sizeof(nm));
        if(strcmp(nm,"userdata")==0){memcpy(ud_guid,e+16,16);have_ud_guid=1;break;}
    }

    if(is_check){
        int ok=1;
        const char *wn[3]={"nabu_esp","nabu_system","userdata"};
        uint32_t sl[3]={30,31,32};
        for(int k=0;k<3;k++){
            uint8_t *e=ents+sl[k]*esz;
            char nm[40]; entry_name(e,nm,sizeof(nm));
            uint64_t s=r64(e+32), en=r64(e+40);
            printf("slot #%u: name='%s' LBA %llu..%llu\n",sl[k]+1,nm,(unsigned long long)s,(unsigned long long)en);
            if(k==0 && (strcmp(nm,"nabu_esp")||s!=es_s||en!=es_e)) ok=0;
            if(k==1 && (strcmp(nm,"nabu_system")||s!=sy_s||en!=sy_e)) ok=0;
            if(k==2 && (strcmp(nm,"userdata")||s<sy_e+1||en>tail_aligned||en<s)) ok=0;
        }
        close(fd); return ok?0:10;
    }

    if(is_fix){
        // Minimal fix: require existing slot #33 userdata, update ONLY slots #31 and #32.
        if(!have_slot33_ud){fprintf(stderr,"ABORT: fix mode requires existing slot #33 userdata.\n");return 6;}
        // Ensure slots 31/32 are empty or managed names (avoid touching unknown)
        for(int idx=30; idx<=31; idx++){
            uint8_t *e=ents+idx*esz;
            if(entry_empty(e,esz)) continue;
            char nm[40]; entry_name(e,nm,sizeof(nm));
            if(strcmp(nm,"nabu_esp")&&strcmp(nm,"nabu_system")&&strcmp(nm,"hakios_system")&&strcmp(nm,"hakios_data")){
                fprintf(stderr,"ABORT: slot #%d is '%s' (not managed); refusing to overwrite.\n",idx+1,nm);return 6;
            }
        }
        // Keep copies of all entries except 30/31 for verification
        uint8_t *before=malloc(hdr_count*esz); memcpy(before,ents,hdr_count*esz);
        make_entry(ents+30*esz,esz,EFI_SYS,"nabu_esp",es_s,es_e,NULL);
        make_entry(ents+31*esz,esz,LINUX_FS,"nabu_system",sy_s,sy_e,NULL);
        // Verify every entry except 30/31 is byte-identical
        for(uint32_t i=0;i<hdr_count;i++){
            if(i==30||i==31) continue;
            if(memcmp(before+i*esz,ents+i*esz,esz)!=0){fprintf(stderr,"internal error: entry %u changed\n",i+1);return 7;}
        }
        free(before);
        printf("nabu_esp: slot #31 LBA %llu..%llu (256 MiB)\n",(unsigned long long)es_s,(unsigned long long)es_e);
        printf("nabu_system: slot #32 LBA %llu..%llu (45 GiB)\n",(unsigned long long)sy_s,(unsigned long long)sy_e);
        printf("userdata: slot #33 preserved LBA %llu..%llu (unchanged)\n",(unsigned long long)ud_s,(unsigned long long)ud_e);
    } else {
        // Full stage-1 apply: wipe slots #31+ and rebuild; preserve existing slot #33 userdata if present.
        for(uint32_t i=30;i<hdr_count;i++) memset(ents+i*esz,0,esz);
        make_entry(ents+30*esz,esz,EFI_SYS,"nabu_esp",es_s,es_e,NULL);
        make_entry(ents+31*esz,esz,LINUX_FS,"nabu_system",sy_s,sy_e,NULL);
        if(have_slot33_ud){
            memcpy(ents+32*esz,saved_ud,128);
        } else {
            make_entry(ents+32*esz,esz,LINUX_FS,"userdata",ud_s,ud_e,have_ud_guid?ud_guid:NULL);
        }
        printf("nabu_esp: slot #31 LBA %llu..%llu (256 MiB)\n",(unsigned long long)es_s,(unsigned long long)es_e);
        printf("nabu_system: slot #32 LBA %llu..%llu (45 GiB)\n",(unsigned long long)sy_s,(unsigned long long)sy_e);
        printf("userdata: slot #33 LBA %llu..%llu (%s)\n",(unsigned long long)ud_s,(unsigned long long)ud_e,have_slot33_ud?"preserved":"new");
    }

    uint8_t *t_copy=malloc(hdr_count*esz); memcpy(t_copy,ents,hdr_count*esz);
    uint32_t arr_crc=crc32b(t_copy,hdr_count*esz);
    uint64_t t_sectors=(hdr_count*esz+SEC-1)/SEC;
    uint8_t bh[4096], nh[4096]; memset(bh,0,4096); memcpy(bh,ph,92); memset(nh,0,4096); memcpy(nh,ph,92);
    uint64_t barr_lba=(total-1)-t_sectors;
    w64(nh+24,1); w64(nh+32,total-1); w64(nh+48,last_usable); w64(nh+72,2);
    w32(nh+80,hdr_count); w32(nh+84,esz); w32(nh+88,arr_crc); w32(nh+16,0); w32(nh+16,crc32b(nh,92));
    w64(bh+24,total-1); w64(bh+32,1); w64(bh+48,last_usable); w64(bh+72,barr_lba);
    w32(bh+80,hdr_count); w32(bh+84,esz); w32(bh+88,arr_crc); w32(bh+16,0); w32(bh+16,crc32b(bh,92));

    int bkf=open("/tmp/part165-old-gpt.bin",O_WRONLY|O_CREAT|O_TRUNC,0600);
    if(bkf>=0){ssize_t w=write(bkf,buf,win_sz);(void)w;close(bkf);}

    sync();
    if(pwrite_full(fd,barr_lba*SEC,t_copy,hdr_count*esz)||pwrite_full(fd,(total-1)*SEC,bh,SEC)||
       pwrite_full(fd,2*SEC,t_copy,hdr_count*esz)||pwrite_full(fd,SEC,nh,SEC)){perror("pwrite GPT");close(fd);return 7;}
    fsync(fd); sync(); ioctl(fd,BLKRRPART);

    uint8_t *chk=calloc(1,win_sz);
    if(!chk||pread_full(fd,0,chk,win_sz)||memcmp(chk+SEC,nh,92)||memcmp(chk+2*SEC,t_copy,hdr_count*esz)){
        fprintf(stderr,"post-write primary GPT verify failed\n");close(fd);return 8;
    }
    uint8_t bhb[SEC];
    if(pread_full(fd,(total-1)*SEC,bhb,SEC)||memcmp(bhb,bh,92)){fprintf(stderr,"backup GPT verify failed\n");close(fd);return 9;}
    close(fd); free(chk); free(t_copy); free(buf);
    fprintf(stderr,"PART165 OK: GPT written & verified (%s).\n",is_fix?"fix mode, userdata untouched":"apply");
    return 0;
}
