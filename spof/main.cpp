#include <stdio.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <net/if.h>
#include <string.h>
#include <pcap.h>
#include <stdlib.h> 
#include "arp.h"
#include "eth.h"
#include "ip.h"
#include "tcp.h"
#include "mac_addr.h"
#include "err.h"

int main(int argc, char *argv[]){
    char* name = argv[1];
    ip_collection collete[argc/2];
    pcap_t* pcap;

    pcap = ReturnPcap(argc, name); //초반 오류 처리 + pcap 오류처리까지 한번에
    
    makecollet(collete,pcap, argc,argv, name); //argv 받은 값들 배열로 구조체 배열로 만들어서 활용하기
    infect(collete, pcap, (argc - 2) / 2, name); 
    //처음에는 일단 조건문 없이 target pc와 연결을 해주기 위해서 reply.
    while(1){
        infect(collete, pcap, (argc - 2) / 2, name); 
        //그 다음에 감염된 애들한테 패킷을 받아오는 짓들을 해야함.
        receiveandsend(pcap, collete, (argc-2)/2, name);
        // pcap_sendpacket을 보내고 그 뒤에 reply를 어떻게 받는지 몰라서 진짜 다 패킷을 뜯어서 확인해봐야하나?
        // 여러 가지 고민을 하다가 gpt를 사용하였습니다.
        sleep (3);
    }
}
