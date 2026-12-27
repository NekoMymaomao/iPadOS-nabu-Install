// adtseed: fill /chosen/random-seed in an existing kernel.macho.adt with 64 random bytes.
// usage: adtseed <path-to-kernel.macho.adt>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

static uint32_t le32(const uint8_t *p){return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static int walk_node(uint8_t *buf, long sz, long *off, int depth, const uint8_t seed[64], int *patched){
    if(depth>32 || *off+8>sz) return -1;
    uint32_t props=le32(buf+*off), children=le32(buf+*off+4); *off+=8;
    for(uint32_t i=0;i<props;i++){
        if(*off+36>sz) return -1;
        const char *name=(const char*)(buf+*off);
        uint32_t len=le32(buf+*off+32);
        uint8_t *val=buf+*off+36;
        if(*off+36+(long)((len+3)&~3U)>sz) return -1;
        if(strncmp(name,"random-seed",31)==0 && strlen(name)<32){
            if(len!=64) return -2;
            memcpy(val,seed,64); (*patched)++;
        }
        *off += 36 + (long)((len+3)&~3U);
    }
    for(uint32_t i=0;i<children;i++) if(walk_node(buf,sz,off,depth+1,seed,patched)!=0) return -1;
    return 0;
}
int main(int argc,char**argv){
    if(argc!=2){fprintf(stderr,"usage: adtseed <kernel.macho.adt>\n");return 64;}
    int fd=open(argv[1],O_RDWR); if(fd<0){perror("open adt");return 1;}
    struct stat st; if(fstat(fd,&st)!=0 || st.st_size<=0){perror("stat");return 2;}
    long sz=st.st_size; uint8_t *buf=malloc(sz); if(!buf)return 3;
    if(pread(fd,buf,sz,0)!=sz){fprintf(stderr,"adtseed: read failed\n");return 4;}
    uint8_t seed[64]; int u=open("/dev/urandom",O_RDONLY);
    if(u<0 || read(u,seed,64)!=64){fprintf(stderr,"adtseed: urandom failed\n");if(u>=0)close(u);return 5;}
    close(u);
    long off=0; int patched=0;
    if(walk_node(buf,sz,&off,0,seed,&patched)!=0 || off!=sz || patched!=1){
        fprintf(stderr,"adtseed: parse failed (off=%ld sz=%ld patched=%d)\n",off,sz,patched);return 6;
    }
    if(pwrite(fd,buf,sz,0)!=sz){fprintf(stderr,"adtseed: write failed\n");return 7;}
    fsync(fd); close(fd); free(buf);
    fprintf(stderr,"adtseed: random-seed filled (64 bytes)\n"); return 0;
}
