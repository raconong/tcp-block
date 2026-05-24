#include <pcap.h>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <algorithm>


//기타 정의
#define ETH_IP 0x0800
#define FIN 0x01 //정상 종료
#define RST 0x04 //강제 초기화
#define ACK 0x10 //응답 확인

#pragma pack(push, 1)

//구조체 정의
struct EthHdr{
    uint8_t dmac[6],smac[6];
    uint16_t type;
};
struct IpHdr {
    uint8_t vhl, tos;
    uint16_t len, id, off;
    uint8_t ttl, proto;
    uint16_t sum;
    uint32_t sip, dip;
};

struct TcpHdr {
    uint16_t sport, dport;
    uint32_t seq, ack;
    uint8_t off, flags;
    uint16_t win, sum, urp;
};

//체크섬 계산
struct PseudoHdr {
    uint32_t sip, dip;
    uint8_t zero, proto;
    uint16_t len;
};

#pragma pack(pop)

uint8_t mymac[6];
pcap_t* handle;
int rawsock; //raw socket 식별번호 

//16비트 단위로 결합 
uint32_t sum_16(const void* buf, int len) {
    uint32_t sum = 0;
    uint16_t* p = (uint16_t*)buf;
    while (len > 1) {
        sum += *p++;
        len -= 2;
    }
    if (len == 1) {
        sum += *(uint8_t*)p;
    }
    return sum;
}

//ip 헤더 checksum용 함수 
uint16_t checksum(const void* buf, int len) {
    uint32_t sum = sum_16(buf, len);
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return ~sum;
}


//tcp checksum 계산
uint16_t tcp_checksum(IpHdr* ip, TcpHdr* tcp, const uint8_t* data, int data_len) {
    PseudoHdr ph = { ip->sip, ip->dip, 0, IPPROTO_TCP, htons(sizeof(TcpHdr) + data_len) };
    uint32_t sum = sum_16(&ph, sizeof(ph)) // 가상 헤더 합           
                 + sum_16(tcp, sizeof(TcpHdr)) // tcp 헤더 합           
                 + (data_len > 0 ? sum_16(data, data_len) : 0); //gttp헤더 합 
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return ~sum;
}

//get mac 
bool get_mac(const char* dev){
    struct ifreq ifr{};
    strncpy(ifr.ifr_name, dev, IFNAMSIZ - 1);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    bool success=(s>=0&&ioctl(s,SIOCGIFHWADDR,&ifr)==0);
    if(success){
        memcpy(mymac,ifr.ifr_hwaddr.sa_data,6);
    }
    if (s >= 0) close(s);
    return success;
}

//정방향 차단
//유해 패킷이 탐지되었을 때 같은 방향으로 송신되는 패킷을 Forward block packet
// 반대 방향으로 송신되는 패킷을 Backward block packet이라고 한다
//  유해 packet 탐지 및 차단 장비에서는 Forward와 Backward 방향으로 각각 RST 혹은 FIN 둘 중 하나를 선택하여 전송하게 된다.



/*
 * 1. 정방향 차단 패킷 송신 (구조체 일괄 초기화 적용)
 */
void send_forward_rst(EthHdr*oe, IpHdr* oi, TcpHdr*ot, int data_len){
    uint8_t buf[sizeof(EthHdr)+sizeof(IpHdr)+sizeof(TcpHdr)]{};
    EthHdr* eth=(EthHdr*)buf;
    IpHdr* ip =(IpHdr*)(eth+1);
    TcpHdr* tcp=(TcpHdr*)(ip+1);

    //ethernet 
    *eth=*oe;
    memcpy(eth->smac, mymac, 6);

    //ip
    //struct IpHdr { uint8_t vhl, tos; uint16_t len, id, off; uint8_t ttl, proto; uint16_t sum; uint32_t sip, dip; };
    *ip={0x45,0,htons(sizeof(IpHdr)+sizeof(TcpHdr)),0,0,oi->ttl,IPPROTO_TCP,0,oi->sip,oi->dip};
    ip->sum=checksum((uint8_t*)ip,sizeof(IpHdr));

    //tcp
    *tcp = {ot->sport, ot->dport, htonl(ntohl(ot->seq) + data_len), ot->ack, (uint8_t)((sizeof(TcpHdr) / 4) << 4), RST | ACK, 0, 0, 0};
    tcp->sum=tcp_checksum(ip,tcp,nullptr,0);

    pcap_sendpacket(handle, buf, sizeof(buf));
}

//역방향
void send_backward_fin(IpHdr* oi,TcpHdr* ot, int data_len){
    const char* msg ="HTTP/1.0 302 Redirect\r\n""Location: http://warning.or.kr\r\n""\r\n";
    int msg_len=strlen(msg);
    int pkt_len=sizeof(IpHdr)+sizeof(TcpHdr)+msg_len;


    uint8_t buf[1024]{};
    IpHdr* ip =(IpHdr*)(buf);
    TcpHdr* tcp=(TcpHdr*)(ip+1);
    uint8_t* data=(uint8_t*)(tcp+1);

    memcpy(data,msg,msg_len);

    //ip 헤더
    *ip = {0x45, 0, htons(pkt_len), 0, 0, 128, IPPROTO_TCP, 0, oi->dip, oi->sip}; 
    ip->sum = checksum((uint8_t*)ip, sizeof(IpHdr));
    //tcp
    *tcp = {ot->dport, ot->sport, ot->ack, htonl(ntohl(ot->seq) + data_len), (uint8_t)((sizeof(TcpHdr) / 4) << 4), FIN | ACK, htons(65535), 0, 0}; 
    tcp->sum = tcp_checksum(ip, tcp, data, msg_len);

    sockaddr_in addr{};
    addr.sin_family=AF_INET;
    addr.sin_addr.s_addr=ip->dip;

    sendto(rawsock, buf, pkt_len, 0, (sockaddr*)&addr, sizeof(addr));
}


//파싱 및 확인용 
void check_packet(const uint8_t* packet, int caplen,const char* pattern){
    int eth_len = sizeof(EthHdr);
    if (caplen < (int)(sizeof(EthHdr) + sizeof(IpHdr))) return;
    //Ethhdr
    EthHdr* eth = (EthHdr*)packet;
    if (ntohs(eth->type) != ETH_IP) return;

    //IP헤더
    IpHdr* ip = (IpHdr*)(packet + eth_len);
    int ip_hl = (ip->vhl & 0x0f) * 4;
    if (ip_hl < 20) return;
    if (ip->proto != IPPROTO_TCP) return;

    //tcp 헤더 
    TcpHdr* tcp = (TcpHdr*)((uint8_t*)ip + ip_hl);
    int tcp_hl = ((tcp->off >> 4) & 0x0f) * 4;
    if(tcp_hl<20)return;

    //tcp data
    int data_len = ntohs(ip->len) - ip_hl - tcp_hl;
    if (data_len <= 0) return;

    //패턴 확인
    uint8_t* data = (uint8_t*)tcp + tcp_hl;
    uint8_t* data_end = data + data_len;
    if (std::search(data, data_end, pattern, pattern + strlen(pattern)) == data_end) return;
    send_forward_rst(eth, ip, tcp, data_len);
    send_backward_fin(ip, tcp, data_len);


}

int main(int argc, char* argv[]) {
    //인자 확인
    if (argc != 3) return -1;

    //인터페이스, 찾을 문자열 
    const char* dev = argv[1];
    const char* pattern = argv[2];

    //맥 주소 
    if (!get_mac(dev)) return -1;

    //raw socket
    rawsock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (rawsock < 0) return -1;
    int opt = 1;
    setsockopt(rawsock, IPPROTO_IP, IP_HDRINCL, &opt, sizeof(opt));

    //pcap
    char errbuf[PCAP_ERRBUF_SIZE];
    handle = pcap_open_live(dev, BUFSIZ, 1, 1, errbuf);
    if (!handle) return -1;
    

    //80번 포트만 확인
    bpf_program fp;
    pcap_compile(handle, &fp, "tcp port 80", 1, PCAP_NETMASK_UNKNOWN);
    pcap_setfilter(handle, &fp);
    pcap_freecode(&fp);

    pcap_pkthdr* header;
    const u_char* packet;

    while (pcap_next_ex(handle, &header, &packet) >= 0)
        check_packet(packet, header->caplen, pattern);

    pcap_close(handle);
    close(rawsock);
    return 0;
}
