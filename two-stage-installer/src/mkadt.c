// mkadt: produce personalized kernel.macho.adt from a template by replacing MAC addresses.
// Reads Wi-Fi MAC from persist ext4 files (handled by shell passing files to us) or command line hex strings.
// usage: mkadt <template_adt> <out_adt> <wifi_mac_hex_12> <bt_hci_hex_12>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int unhex(const char *s, uint8_t *b, int n){for(int i=0;i<n;i++){unsigned v;if(sscanf(s+2*i,"%2x",&v)!=1)return -1;b[i]=(uint8_t)v;}return 0;}

int main(int argc,char**argv){
    if(argc!=5){fprintf(stderr,"usage: mkadt tpl out wifihex bthex\n");return 64;}
    FILE*f=fopen(argv[1],"rb"); if(!f){perror("tpl");return 1;}
    fseek(f,0,SEEK_END); long sz=ftell(f); fseek(f,0,SEEK_SET);
    uint8_t*b=malloc(sz); if(fread(b,1,sz,f)!=(size_t)sz){return 2;} fclose(f);
    uint8_t wp[6], bp[6], bch[6]; unhex(argv[3],wp,6); unhex(argv[4],bp,6);
    // Template values: wifi A2 B2 C3 D4 E5 F6 ; chosen BT 06 05 04 03 02 01
    uint8_t wt[6]={0xA2,0xB2,0xC3,0xD4,0xE5,0xF6};
    uint8_t bt_prop[6]={0x06,0x05,0x04,0x03,0x02,0x01};
    // chosen mac-address-bluetooth0 value: unique preceding key string "mac-address-bluetooth0"
    int nw=0, nb=0;
    // Replace wifi where preceded within 64 bytes by "mac-address-wifi0"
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
    FILE*o=fopen(argv[2],"wb"); if(!o){perror("out");return 3;}
    fwrite(b,1,sz,o); fclose(o);
    fprintf(stderr,"mkadt: replaced wifi=%d bt=%d\n",nw,nb);
    return (nw>=1 && nb>=1)?0:4;
}
