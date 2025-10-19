#include "utils.h"

void handle_ipv4(const struct ip* ip_header, int total_packet_len) {
    int length = ip_header->ip_hl * 4;      // length of ip header

    printf("\nL3 (IPv4): Src IP: %s | Dst IP: %s | ", 
        inet_ntoa(ip_header->ip_src), 
        inet_ntoa(ip_header->ip_dst)
    );
    u_char ip_p = ip_header->ip_p;
    if (ip_p == IPPROTO_TCP) {
        printf("TCP (%d) ", ip_p);
    } else if (ip_p == IPPROTO_UDP) {
        printf("UDP (%d) ", ip_p);
    } else {
        printf("Unknown (%d) ", ip_p);
    }

    printf(" | TTL: %d\n", ip_header->ip_ttl);

    printf("ID: 0x%04x | Total Length: %d | Header Length: %d bytes\n",
           ntohs(ip_header->ip_id),
           ntohs(ip_header->ip_len),
           length
        );

    if (ip_p == IPPROTO_TCP) {
        const struct tcphdr* tcp_header = (const struct tcphdr*)((u_char*)ip_header + length);
        tcp(tcp_header, length, total_packet_len);

    } else if (ip_p == IPPROTO_UDP) {
        const struct udphdr* udp_header = (const struct udphdr*)((u_char*)ip_header + length);
        udp(udp_header, length, total_packet_len);
    } else {
        
    }
}



void handle_ipv6(const struct ip6_hdr* ipv6_header, int total_packet_len) {
    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];

    // ip address from binary to printable text format
    inet_ntop(AF_INET6, &ipv6_header->ip6_src, src_ip, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, &ipv6_header->ip6_dst, dst_ip, INET6_ADDRSTRLEN);

    printf("\nL3 (IPv6): Src IP: %s | Dst IP: %s\n", src_ip, dst_ip);


    uint32_t flow_val = ntohl(ipv6_header->ip6_flow);

    // shift right 20 bits, then mask the lower 8 bits
    uint8_t traffic_class = (flow_val >> 20) & 0xFF;

    // mask the lower 20 bits
    uint32_t flow_label = flow_val & 0xFFFFF;

    // ip6_nxt severs same purpose as protocol field in ipv4 tells what kind of data is inside ipv6 

    printf("\nNext Header: ");
    if (ipv6_header->ip6_nxt == IPPROTO_TCP) {
        printf("TCP (%d)", ipv6_header->ip6_nxt);
    } else if (ipv6_header->ip6_nxt == IPPROTO_UDP) {
        printf("UDP (%d)", ipv6_header->ip6_nxt);
    } else {
        printf("Unknown (%d)", ipv6_header->ip6_nxt);
    }

    // ip6_hlim is hop limit same as ttl time to live of ipv4 
    //  It's a counter that is decremented by each router, preventing the packet from looping forever.

    // ip6_plen payload length. len of data payload following the ipv6 header in bytes
    // The ntohs() function is used here to convert the 16-bit number from network byte order to the host computer's byte order

    printf(" | Hop Limit: %d | Payload Length: %d | Traffic Class: 0x%02x | Flow Label: 0x%05x\n", ipv6_header->ip6_hlim, ntohs(ipv6_header->ip6_plen), traffic_class, flow_label);


    // header length of ipv6 is fixed that is 40 bytes

    if (ipv6_header->ip6_nxt == IPPROTO_TCP) {
        const struct tcphdr* tcp_header = (const struct tcphdr*)((u_char*)ipv6_header + 40);
        tcp(tcp_header, 40, total_packet_len);      // ipv6 header has fixed size of 40
    } else if (ipv6_header->ip6_nxt == IPPROTO_UDP) {
        const struct udphdr* udp_header = (const struct udphdr*)((u_char*)ipv6_header + 40);
        udp(udp_header, 40, total_packet_len);         // ipv6 header has fixed size of 40
    } else {
    
    }
    
}



void handle_arp(const struct ether_arp* arp_header) {

    printf("\nL3 (ARP): Operation: ");

    if (ntohs(arp_header->arp_op) == ARPOP_REQUEST) {
        printf("Request (1)");
    } else if (ntohs(arp_header->arp_op) == ARPOP_REPLY) {
        printf("Reply (2)");
    } else {
        printf("Unknown (%d)", ntohs(arp_header->arp_op));
    }

    printf(" | Sender IP: %d.%d.%d.%d", 
        arp_header->arp_spa[0],
        arp_header->arp_spa[1],
        arp_header->arp_spa[2],
        arp_header->arp_spa[3]
    );

    printf(" | Target IP: %d.%d.%d.%d\n",
        arp_header->arp_tpa[0], 
        arp_header->arp_tpa[1],
        arp_header->arp_tpa[2], 
        arp_header->arp_tpa[3]
    );


    printf(" Sender MAC: %02x:%02x:%02x:%02x:%02x:%02x",
        arp_header->arp_sha[0], 
        arp_header->arp_sha[1], 
        arp_header->arp_sha[2],
        arp_header->arp_sha[3], 
        arp_header->arp_sha[4], 
        arp_header->arp_sha[5]
    );

    printf(" | Target MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
        arp_header->arp_tha[0], 
        arp_header->arp_tha[1], 
        arp_header->arp_tha[2],
        arp_header->arp_tha[3], 
        arp_header->arp_tha[4], 
        arp_header->arp_tha[5]
    );

    printf(" HW Type: %d | Proto Type: 0x%04x | HW Len: %d | Proto Len: %d\n",
        ntohs(arp_header->arp_hrd), // hardware type (e.g., 1 for Ethernet)
        ntohs(arp_header->arp_pro), // protocol type (e.g., 0x0800 for IPv4)
        arp_header->arp_hln,        // hardware length (e.g., 6 for MAC)
        arp_header->arp_pln         // protocol length (e.g., 4 for IPv4)
    );

}




