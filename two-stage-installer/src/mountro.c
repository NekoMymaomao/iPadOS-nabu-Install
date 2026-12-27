// mountro: direct mount(2)/umount2(2) helper for TWRP (bypasses TWRP's mount wrapper).
// usage: mountro <dev> <dir> <fstype|auto> | mountro umount <dir>
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/mount.h>
int main(int argc,char**argv){
    if(argc==3 && !strcmp(argv[1],"umount")){
        if(umount2(argv[2],0)!=0){fprintf(stderr,"umount2(%s): %s\n",argv[2],strerror(errno));return 1;}
        return 0;
    }
    if(argc!=4){fprintf(stderr,"usage: %s <dev> <dir> <fstype|auto> | %s umount <dir>\n",argv[0],argv[0]);return 64;}
    const char *fs = !strcmp(argv[3],"auto") ? NULL : argv[3];
    if(mount(argv[1],argv[2],fs,MS_RDONLY,NULL)!=0){
        fprintf(stderr,"mount(%s,%s,%s): %s\n",argv[1],argv[2],fs?fs:"auto",strerror(errno));
        return 1;
    }
    return 0;
}
