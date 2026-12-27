// mkadt: personalize kernel.macho.adt template:
//   1) fill /chosen/random-seed with 64 random bytes (XNU panics if zero)
//   2) replace placeholder Wi-Fi and Bluetooth MAC addresses
// usage: mkadt <template_adt> <out_adt> <wifi_mac_hex_12> <bt_hci_hex_12>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>

static uint32_t le32(const uint8_t *p){return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static int unhex(const char *s, uint8_t *b, int n){for(int i=0;i<n;i++){unsigned v;if(sscanf(s+2*i,"%2x",&v)!=1)return -1;b[i]=(uint8_t)v;}return 0;}

static int walk_node(const uint8_t *buf, long sz, long *off, int depth, const uint8_t seed[64], int *patched){
    if(depth>32 || *off+8>sz) return -1;
    uint32_t props=le32(buf+*off), children=le32(buf+*off+4); *off+=8;
    for(uint32_t i=0;i<props;i++){
        if(*off+36>sz) return -1;
        const char *name=(const char*)(buf+*off);
        uint32_t len=le32(buf+*off+32);
        uint8_t *val=(uint8_t*)(buf+*off+36);
        if(*off+36+(long)((len+3)&~3U)>sz) return -1;
        if(strncmp(name,"random-seed",31)==0 && strlen(name)<32){
            if(len!=64){fprintf(stderr,"mkadt: random-seed len=%u expected 64\n",len);return -1;}
            memcpy(val,seed,64); (*patched)++;
        }
        *off += 36 + (long)((len+3)&~3U);
    }
    for(uint32_t i=0;i<children;i++){
        if(walk_node(buf,sz,off,depth+1,seed,patched)!=0) return -1;
    }
    return 0;
}

static int fill_random_seed(uint8_t *buf, long sz){
    uint8_t seed[64];
    int fd=open("/dev/urandom",O_RDONLY);
    if(fd<0 || read(fd,seed,64)!=64){fprintf(stderr,"mkadt: urandom failed\n");if(fd>=0)close(fd);return -1;}
    close(fd);
    long off=0; int patched=0;
    if(walk_node(buf,sz,&off,0,seed,&patched)!=0) return -1;
    if(off!=sz){fprintf(stderr,"mkadt: trailing bytes %ld (parsed %ld)\n",sz-off,off);return -1;}
    if(patched!=1){fprintf(stderr,"mkadt: random-seed patched %d times (expected 1)\n",patched);return -1;}
    return 0;
}

int main(int argc,char**argv){
    if(argc!=5){fprintf(stderr,"usage: mkadt <template_adt> <out_adt> <wifi_hex> <bt_hex>\n");return 64;}
    FILE*f=fopen(argv[1],"rb"); if(!f){perror("tpl");return 1;}
    fseek(f,0,SEEK_END); long sz=ftell(f); fseek(f,0,SEEK_SET);
    uint8_t*b=malloc(sz); if(!b||fread(b,1,sz,f)!=(size_t)sz){fprintf(stderr,"mkadt: read failed\n");return 2;} fclose(f);
    uint8_t wp[6], bp[6];
    if(unhex(argv[3],wp,6)||unhex(argv[4],bp,6)){fprintf(stderr,"mkadt: bad MAC hex\n");return 64;}
    if(fill_random_seed(b,sz)!=0)return 3;
    // Template values: wifi A2 B2 C3 D4 E5 F6 ; chosen BT 06 05 04 03 02 01
    uint8_t wt[6]={0xA2,0xB2,0xC3,0xD4,0xE5,0xF6};
    uint8_t bt_prop[6]={0x06,0x05,0x04,0x03,0x02,0x01};
    int nw=0, nb=0;
    for(long i=0;i<=sz-6;i++){
        if(memcmp(b+i,wt,6)==0){
            for(long back=(i>64?i-64:0); back<i; back++){
                if(memcmp(b+back,"mac-address-wifi0",16)==0){memcpy(b+i,wp,6);nw++;break;}
            }
        }
        if(memcmp(b+i,bt_prop,6)==0){
            for(long back=(i>64?i-64:0); back<i; back++){
                if(memcmp(b+back,"mac-address-bluetooth0",21)==0){memcpy(b+i,bp,6);nb++;break;}
            }
        }
    }
    FILE*o=fopen(argv[2],"wb"); if(!o){perror("out");return 4;}
    fwrite(b,1,sz,o); fclose(o);
    fprintf(stderr,"mkadt: random-seed filled, wifi replaced=%d, bt replaced=%d\n",nw,nb);
    return (nw>=1 && nb>=1)?0:5;
}
