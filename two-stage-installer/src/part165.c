// part165: Stage-1 ONLY partition editor for nabu LUN0 (Scheme B).
// Slots: #31 nabu_esp (128MiB), #32 nabu_system (46GiB), #33 userdata (rest from 11GiB).
// Wipes ALL GPT slots from #31 to end, leaves #1..#30 byte-identical.
// usage: part165 check|apply <disk>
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
static const uint8_t EFI_SYS[16]={0x28,0x73,0x2a,0xc1,0xf8,0x1f,0xd2,0x11,0xba,0x4b,0x00,0xa0,0xc9,0x3e,0xc9,0x3b};

int main(int argc,char**argv){
    crc_init();
    if(argc<3){fprintf(stderr,"usage: part165 check|apply <disk>\n");return 64;}
    int is_apply=!strcmp(argv[1],"apply");
    int fd=open(argv[2],is_apply?O_RDWR:O_RDONLY);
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

    // Scheme B exact geometry (1 MiB aligned tail boundary)
    uint64_t es_s=2883584ULL, es_e=2916351ULL;       // #31: 128 MiB @ 11 GiB
    uint64_t sy_s=2916352ULL, sy_e=14974975ULL;       // #32: 46 GiB exact
    uint64_t ud_s=14974976ULL;                       // #33: starts after sy
    uint64_t tail_aligned=(last_usable/256ULL)*256ULL - 1ULL; // 1 MiB aligned end
    uint64_t ud_e=tail_aligned;
    if(ud_e<ud_s || sy_e>last_usable){fprintf(stderr,"disk too small for scheme B layout\n");return 5;}

    // Protect slots #1..#30 (indices 0..29): refuse if ANY overlap with our 3 target ranges
    for(uint32_t i=0;i<30 && i<hdr_count;i++){
        uint8_t *e=ents+i*esz;
        int empty=1; for(uint32_t k=0;k<esz;k++) if(e[k]){empty=0;break;}
        if(empty) continue;
        char name[37]={0}; for(int k=0;k<36;k++) name[k]=(char)e[56+2*k];
        uint64_t s=r64(e+32), en=r64(e+40);
        int ov=(s<=es_e&&en>=es_s)||(s<=sy_e&&en>=sy_s)||(s<=ud_e&&en>=ud_s);
        if(ov){fprintf(stderr,"ABORT safety: protected slot #%u '%s' overlaps target! Nothing written.\n",i+1,name);return 6;}
    }

    // Save existing userdata unique GUID if present anywhere (prefer index 30)
    uint8_t ud_guid[16]={0}; int have_ud=0;
    for(uint32_t i=0;i<hdr_count;i++){
        uint8_t *e=ents+i*esz; char name[37]={0}; for(int j=0;j<36;j++) name[j]=(char)e[56+2*j];
        if(strcmp(name,"userdata")==0){memcpy(ud_guid,e+16,16);have_ud=1;break;}
    }

    if(!is_apply){
        int ok=1; const char *wn[3]={"nabu_esp","nabu_system","userdata"}; uint32_t sl[3]={30,31,32};
        uint64_t ws[3]={es_s,sy_s,ud_s}, we[3]={es_e,sy_e,ud_e};
        for(int k=0;k<3;k++){
            uint8_t *e=ents+sl[k]*esz; char name[37]={0}; for(int j=0;j<36;j++) name[j]=(char)e[56+2*j];
            printf("slot #%u: name='%s' LBA %llu..%llu\n",sl[k]+1,name,(unsigned long long)r64(e+32),(unsigned long long)r64(e+40));
            if(strcmp(name,wn[k])||r64(e+32)!=ws[k]||r64(e+40)!=we[k])ok=0;
        }
        close(fd);return ok?0:10;
    }

    // Wipe ALL slots from #31 to end
    for(uint32_t i=30;i<hdr_count;i++) memset(ents+i*esz,0,esz);

    const char *names[3]={"nabu_esp","nabu_system","userdata"};
    uint64_t starts[3]={es_s,sy_s,ud_s}, ends[3]={es_e,sy_e,ud_e};
    uint32_t slots[3]={30,31,32};
    for(int k=0;k<3;k++){
        uint8_t *e=ents+slots[k]*esz; memset(e,0,esz);
        memcpy(e,k==0?EFI_SYS:LINUX_FS,16);
        if(k==2 && have_ud) memcpy(e+16,ud_guid,16);
        else {
            int u=open("/dev/urandom",O_RDONLY); if(u>=0){ssize_t r=read(u,e+16,16);(void)r;close(u);}
            e[26]=(e[26]&0x3f)|0x40; e[32]=(e[32]&0x3f)|0x80;
        }
        w64(e+32,starts[k]); w64(e+40,ends[k]); w64(e+48,0);
        for(int j=0;names[k][j];j++){e[56+2*j]=(uint8_t)names[k][j];e[57+2*j]=0;}
        printf("%s: slot #%u LBA %llu..%llu (%llu MiB)\n",names[k],slots[k]+1,
            (unsigned long long)starts[k],(unsigned long long)ends[k],
            (unsigned long long)((ends[k]-starts[k]+1)*SEC/(1024*1024)));
        fflush(stdout);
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
    fprintf(stderr,"PART165 OK: scheme B GPT written & verified.\n");
    return 0;
}
