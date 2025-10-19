#include "utils.h"

void analyze(int id, struct packet_store* packet) {
    struct pcap_pkthdr* pkthdr = &packet->header;
    const u_char* packet_data = packet->data;

    printf("\n================ Detailed Packet Analysis ====================\n");

    printf("\nSummary: \n");
    printf("  Packet ID:   %d\n", id);
    printf("  Timestamp:   %s", ctime((const time_t*) &pkthdr->ts.tv_sec));
    printf("  Frame Length: %d bytes\n", pkthdr->len);
    printf("  Captured:    %d bytes\n", pkthdr->caplen);

    printf("\n----- Complete Hex Dump ------\n");

    print_payload(packet_data, pkthdr->caplen);  // caplen is captured length of the packet

    printf("\n---------------- Layer by Layer Analysis ------------------\n");

    // l2 
    const struct ether_header* e_header;
    e_header = (const struct ether_header*)packet_data;

    printf("\nLAYER 2:\n");
    printf("=========\n");
    printf("    DST MAC: %02x:%02x:%02x:%02x:%02x:%02x\n", 
        e_header->ether_dhost[0],
        e_header->ether_dhost[1], 
        e_header->ether_dhost[2], 
        e_header->ether_dhost[3],
        e_header->ether_dhost[4], 
        e_header->ether_dhost[5]
    );
    printf("        Hex: ");
    print_bytes_hex(e_header->ether_dhost, 6);

    printf("    Src MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
        e_header->ether_shost[0], 
        e_header->ether_shost[1],
        e_header->ether_shost[2],
        e_header->ether_shost[3], 
        e_header->ether_shost[4], 
        e_header->ether_shost[5]
    );
    printf("        Hex: ");
    print_bytes_hex(e_header->ether_shost, 6);

    printf("    Ethernet Type: \n");

    uint16_t ether_type = ntohs(e_header->ether_type);

    int flag_ipv4 = 0, flag_ipv6 = 0, flag_arp = 0;
    if (ether_type == 0x0800) { // IPv4
        flag_ipv4 = 1;
        printf("IPV4 (0x0800)\n");
    } else if (ether_type == 0x86DD) { // IPv6
        flag_ipv6 = 1;
        printf("IPv6 (0x86DD)\n");
    } else if (ether_type == 0x0806) {  // ARP
        flag_arp = 1;
        printf("ARP (0x0806)\n");
    } else {
        printf("Unknown (0x%04x)\n", ether_type);
    }

    printf("        Hex: ");
    print_bytes_hex((u_char*)&e_header->ether_type, 2);

    printf("\nLAYER 3:");

    if (flag_ipv4) {
        printf(" (IPv4)\n================\n");
        const struct ip* ip_header;
        ip_header = (const struct ip*)(packet_data + sizeof(struct ether_header));

        int length = ip_header->ip_hl * 4;      // length of ip header

        printf("    Version: %d\n", ip_header->ip_v);

        printf("    Header Length: %d bytes\n", length);

        printf("    Total Length: %d bytes\n", ntohs(ip_header->ip_len));

        printf("    Identification: 0x%04x (%d)\n", ntohs(ip_header->ip_id), ntohs(ip_header->ip_id));

        printf("    Time to Live: %d\n", ip_header->ip_ttl);

        printf("    Header Checksum: 0x%04x\n", ntohs(ip_header->ip_sum));
        
        printf("    Src IP: %s\n", inet_ntoa(ip_header->ip_src));

        printf("    Dst IP: %s\n", inet_ntoa(ip_header->ip_dst));

        u_char ip_p = ip_header->ip_p;

        printf("    Protocol: ");
        if (ip_p == IPPROTO_TCP) {
            printf("TCP (%d) \n", ip_p);
        } else if (ip_p == IPPROTO_UDP) {
            printf("UDP (%d) \n", ip_p);
        } else {
            printf("Unknown (%d) \n", ip_p);
        }

        if (ip_header->ip_p == IPPROTO_TCP) {
            const struct tcphdr* tcp_header = (const struct tcphdr*)((u_char*)ip_header + length);
            analyze_tcp_detailed(tcp_header, length, pkthdr->len);
        } else if (ip_header->ip_p == IPPROTO_UDP) {
            const struct udphdr* udp_header = (const struct udphdr*)((u_char*)ip_header + length);
            analyze_udp_detailed(udp_header, length, pkthdr->len);
        } else {}


    } else if (flag_ipv6) {
        printf(" (IPv6)\n==============\n");

        // llm generated code starts (to print details)
        const struct ip6_hdr* ipv6_header = (const struct ip6_hdr*)(packet_data + sizeof(struct ether_header));
        char ip_str[INET6_ADDRSTRLEN];

        uint32_t flow_val = ntohl(ipv6_header->ip6_flow);

        // Version is the first 4 bits
        uint8_t version = (flow_val >> 28) & 0x0F; 

        // shift right 20 bits, then mask the lower 8 bits
        uint8_t traffic_class = (flow_val >> 20) & 0xFF;

        // mask the lower 20 bits
        uint32_t flow_label = flow_val & 0xFFFFF;
        
        printf("    Version: %d\n", version);

        printf("    Traffic Class: 0x%02x\n", traffic_class);

        printf("    Flow Label: 0x%05x\n", flow_label);

        // prints the raw, unmodified 4-byte (32-bit) hexadecimal value of the ip6_flow field directly from the packet header
        printf("    Raw Flow Field (Hex): "); print_bytes_hex((u_char*)&ipv6_header->ip6_flow, 4);

        printf("    Payload Length: %d bytes\n", ntohs(ipv6_header->ip6_plen));

        printf("        Hex: "); print_bytes_hex((u_char*)&ipv6_header->ip6_plen, 2);

        printf("    Next Header: %d (%s)\n", ipv6_header->ip6_nxt, (ipv6_header->ip6_nxt == IPPROTO_TCP) ? "TCP" : "UDP/Other");
        printf("        Hex: "); print_bytes_hex((u_char*)&ipv6_header->ip6_nxt, 1);
        
        printf("    Hop Limit: %d\n", ipv6_header->ip6_hlim);
        printf("        Hex: "); print_bytes_hex((u_char*)&ipv6_header->ip6_hlim, 1);

        // ip address from binary to printable text format
        inet_ntop(AF_INET6, &ipv6_header->ip6_src, ip_str, INET6_ADDRSTRLEN);

        printf("    Source IP: %s\n", ip_str);
        printf("        Hex: "); print_bytes_hex((u_char*)&ipv6_header->ip6_src, 16);
        
        inet_ntop(AF_INET6, &ipv6_header->ip6_dst, ip_str, INET6_ADDRSTRLEN);
        printf("    Destination IP: %s\n", ip_str);
        printf("        Hex: "); print_bytes_hex((u_char*)&ipv6_header->ip6_dst, 16);

        int ip_header_len = 40; // Fixed size for base IPv6 header
        if (ipv6_header->ip6_nxt == IPPROTO_TCP) {
            const struct tcphdr* tcp_header = (const struct tcphdr*)((u_char*)ipv6_header + ip_header_len);
            analyze_tcp_detailed(tcp_header, ip_header_len, pkthdr->len);
        } else if (ipv6_header->ip6_nxt == IPPROTO_UDP) {
            const struct udphdr* udp_header = (const struct udphdr*)((u_char*)ipv6_header + ip_header_len);
            analyze_udp_detailed(udp_header, ip_header_len, pkthdr->len);
        } else {}
        // llm generated code ends


    } else if (flag_arp) {
        printf(" (Arp)\n===============\n");


        // llm generated code starts (to print details)
        const struct ether_arp* arp_header = (const struct ether_arp*)(packet_data + sizeof(struct ether_header));

        printf("    Hardware Type: %d (%s)\n", ntohs(arp_header->arp_hrd), (ntohs(arp_header->arp_hrd) == 1) ? "Ethernet" : "Unknown");
        printf("        Hex: "); print_bytes_hex((u_char*)&arp_header->arp_hrd, 2);
        
        printf("    Protocol Type: 0x%04x (%s)\n", ntohs(arp_header->arp_pro), (ntohs(arp_header->arp_pro) == ETHERTYPE_IP) ? "IPv4" : "Unknown");
        printf("        Hex: "); print_bytes_hex((u_char*)&arp_header->arp_pro, 2);
        
        printf("    Hardware Length: %d bytes\n", arp_header->arp_hln);

        printf("    Protocol Length: %d bytes\n", arp_header->arp_pln);
        
        printf("    Operation: %d (%s)\n", ntohs(arp_header->arp_op), (ntohs(arp_header->arp_op) == ARPOP_REQUEST) ? "Request" : "Reply");
        printf("        Hex: "); print_bytes_hex((u_char*)&arp_header->arp_op, 2);
        
        printf("    Sender MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
                arp_header->arp_sha[0], arp_header->arp_sha[1], arp_header->arp_sha[2],
                arp_header->arp_sha[3], arp_header->arp_sha[4], arp_header->arp_sha[5]);
        printf("        Hex: "); print_bytes_hex(arp_header->arp_sha, 6);
        
        printf("    Sender IP: %d.%d.%d.%d\n",
                arp_header->arp_spa[0], arp_header->arp_spa[1], arp_header->arp_spa[2], arp_header->arp_spa[3]);
        printf("        Hex: "); print_bytes_hex(arp_header->arp_spa, 4);

        printf("    Target MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
                arp_header->arp_tha[0], arp_header->arp_tha[1], arp_header->arp_tha[2],
                arp_header->arp_tha[3], arp_header->arp_tha[4], arp_header->arp_tha[5]);
        printf("        Hex: "); print_bytes_hex(arp_header->arp_tha, 6);
        
        printf("    Target IP: %d.%d.%d.%d\n",
                arp_header->arp_tpa[0], arp_header->arp_tpa[1], arp_header->arp_tpa[2], arp_header->arp_tpa[3]);
        printf("        Hex: "); print_bytes_hex(arp_header->arp_tpa, 4);
        // llm generated code ends

    } else {}
   
}



void inspect_session() {
    if (packet_count == 0) {
        printf("\nNo packets captured in the last session.\n");
        return;
    }

    printf("\n========== Last Session Summary ==========\n");
    printf("Total Packets Captured: %d\n\n", packet_count);
    
    for (int i = 0; i < packet_count; i++) {
        struct pcap_pkthdr* pkthdr = &packets[i].header;
        const u_char* packet_data = packets[i].data;
        
        printf("Packet #%d | Timestamp: %s", i + 1, ctime((const time_t*)&pkthdr->ts.tv_sec));
        printf("Length: %d bytes | ", pkthdr->len);
        
        // Get basic L3/L4 info
        const struct ether_header* e_header = (const struct ether_header*)packet_data;
        uint16_t ether_type = ntohs(e_header->ether_type);
        
        if (ether_type == 0x0800) { // IPv4
            const struct ip* ip_header = (const struct ip*)(packet_data + sizeof(struct ether_header));
            printf("IPv4: %s -> %s | ", inet_ntoa(ip_header->ip_src), inet_ntoa(ip_header->ip_dst));
            
            if (ip_header->ip_p == IPPROTO_TCP) {
                printf("TCP");
            } else if (ip_header->ip_p == IPPROTO_UDP) {
                printf("UDP");
            } else {
                printf("Protocol: %d", ip_header->ip_p);
            }
        } else if (ether_type == 0x86DD) { // IPv6
            printf("IPv6");
        } else if (ether_type == 0x0806) { // ARP
            printf("ARP");
        } else {
            printf("EtherType: 0x%04x", ether_type);
        }
        
        printf("\n\n");
    }

    printf("\n==========================================\n");

    while (1) {
        int choice = 0;

        printf("\nEnter a Packet ID to inspect (or 0 to return): ");
        
        scanf("%d", &choice);

        if (choice == 0) {
            break;
        } 

        if (choice >= 1 && choice <= packet_count) {
            analyze(choice, &packets[choice - 1]);
        } 
    }
}
