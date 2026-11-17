#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <time.h>

#define ETHER_ADDR_LEN 6

//Create script with gcc main.cpp -o network_monitor -lpcap
//lpcap is crucial, otherwise you will get undefined reference to pcap_open_live

//run with sudo ./script

//After running the script, use curl -4 https://example.com in terminal/wsl to test it

struct sniff_ethernet {
    u_char  ether_dhost[ETHER_ADDR_LEN]; // Destination host address
    u_char  ether_shost[ETHER_ADDR_LEN]; // Source host address
    u_short ether_type;                  // IP? ARP?
};

struct sniff_ip {
#if BYTE_ORDER == LITTLE_ENDIAN
    u_int   ip_hl:4,    // header length
            ip_v:4;     // version
#if BYTE_ORDER == BIG_ENDIAN
    u_int   ip_v:4,     /* version */
            ip_hl:4;    /* header length */
#endif
#endif

    u_char ip_tos; //type of service
    u_short ip_length; //total length
    u_short ip_id; //identification
    u_short ip_off; // offset field
    u_char ip_ttl; //time to live
    u_char ip_protocol; //protocol
    u_short ip_checksum; //checksum
    struct in_addr ip_src,ip_dst; //src and dst ip
};

//ethernet header: 14 bytes
// IP header: 20 bytes (minimum)
// tcp header: 20 bytes (minimum)
// == minimum 54 bytes snap length

void processPacket (u_char *arg, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    const struct sniff_ip *ip;

    //calculate the ethernet size
    int size_ethernet = sizeof(struct sniff_ethernet);

    //Typecast the packet and size to sniff ip struct
    ip = (struct sniff_ip*)(packet + size_ethernet);

    struct tm *local_time = localtime(&pkthdr->ts.tv_sec);
    char time_buffer[64];

    //Format the time, so its readable
    strftime(time_buffer, sizeof(time_buffer), "%Y-%m-%d %H:%M:%S", local_time);

    //Print the output to the terminal
    printf("[%s.%06ld] Src: %-15s -> Dst: %-15s || Wire packet Length: %d bytes\n",
           time_buffer, (long)pkthdr->ts.tv_usec,
           inet_ntoa(ip->ip_src),
           inet_ntoa(ip->ip_dst),
           pkthdr->len);


}

int main() {
    

    pcap_t *pcap_handle; //session handler
    char *device; //device to sniff on
    char errbuf[PCAP_ERRBUF_SIZE]; //error msg
    struct bpf_program filter; //compiled filter

    //Must specify which port and dst/src to filter on - otherwise we filter on both incoming and outgoing
    char filter_app[] = "dst port 80 or dst port 443";

    //minimum snaplength in order to capture tcp traffic
    int snaplen = 54;

    bpf_u_int32 filter_mask; //The netmask
    bpf_u_int32 net; //the ip

    struct pcap_pkthdr header; //the header pcap gives
    const u_char *packet; //the packet



    //Find the device we want to listen on
    device = pcap_lookupdev(errbuf);

    //Find the properties of our device
    pcap_lookupnet(device, &net, &filter_mask, errbuf);

    //Open the session in promiscuous mode - meaning capture all traffic
    // the 1 is for promiscuous mode - 512 meaning read time out in milliseconds
    pcap_handle = pcap_open_live(device, snaplen, 1, 512, errbuf);

    //Compile and apply the filter
    pcap_compile(pcap_handle, &filter, filter_app, 0, net);
    pcap_setfilter(pcap_handle,&filter);

    //loop through the data and capture the packets
    pcap_loop(pcap_handle,-1,processPacket,NULL);


    pcap_close(pcap_handle);
    return 0;

}