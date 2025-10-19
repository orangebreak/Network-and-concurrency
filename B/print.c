#include "utils.h"




// ------------llm generated code begins----------------

void print_payload(const u_char* payload, int len) {
    int i;
    const u_char* ch = payload;

    printf("Data (first %d bytes):\n", len);

    for (i = 0; i < len; i++) {
        printf("%02x ", *ch);
        ch++;

        if ((i + 1) % 16 == 0 || i == len - 1) {
            if (i == len - 1) {
                int padding = 15 - (i % 16);
                for (int j = 0; j < padding; j++) {
                    printf("   ");
                }
            }

            const u_char* ch1 = ch - (i % 16) - 1;

            for (int j = 0; j < (i % 16) + 1; j++) {
                if (isprint(*ch1)) {
                    printf("%c", *ch1);
                } else {
                    printf(".");
                }
                ch1++;
            }
            printf("\n");
        }
    }
}


// ------llm generated code ends-----------






// function that just prints the port name
void print_port(uint16_t port) {
    if (port == 80) {
        printf("%d (HTTP)", port);
    } else if (port == 443) {
        printf("%d (HTTPS)", port);
    } else if (port == 22) {
        printf("%d (SSH)", port);
    } else if (port == 53) {
        printf("%d (DNS)", port);
    } else {
        printf("%d", port);
    }
}




void print_packet_info(int packet_id, const struct pcap_pkthdr* pkthdr, const u_char *packet_data) {
    printf("Packet #%d | Timestamp: %s | Length: %d bytes \n", packet_id, ctime((const time_t *)&pkthdr->ts.tv_sec), pkthdr->len);

    printf("\nL2 (Ethernet): ");

    const struct ether_header* e_header;

    e_header = (const struct ether_header*)packet_data;

    printf("DST MAC: %02x:%02x:%02x:%02x:%02x:%02x", 
        e_header->ether_dhost[0],
        e_header->ether_dhost[1], 
        e_header->ether_dhost[2], 
        e_header->ether_dhost[3],
        e_header->ether_dhost[4], 
        e_header->ether_dhost[5]
    );

    printf(" | Src MAC: %02x:%02x:%02x:%02x:%02x:%02x |\n",
           e_header->ether_shost[0], 
           e_header->ether_shost[1],
           e_header->ether_shost[2],
           e_header->ether_shost[3], 
           e_header->ether_shost[4], 
           e_header->ether_shost[5]
        );
    
    printf("EtherType: ");
    uint16_t ether_type = ntohs(e_header->ether_type);
    
    const struct ip* ip_header;
    ip_header = (const struct ip*)(packet_data + sizeof(struct ether_header));

    if (ether_type == 0x0800) { // IPv4
        printf("IPV4 (0x0800)\n");
        handle_ipv4(ip_header, pkthdr->len);
    } else if (ether_type == 0x86DD) { // IPv6
        const struct ip6_hdr* ipv6_header = (const struct ip6_hdr*)(packet_data + sizeof(struct ether_header));

        printf("IPv6 (0x86DD)\n");
        handle_ipv6(ipv6_header, pkthdr->len);
    } else if (ether_type == 0x0806) {  // ARP
        printf("ARP (0x0806)\n");
        const struct ether_arp* arp_header = (const struct ether_arp*)(packet_data + sizeof(struct ether_header));
        handle_arp(arp_header);
    } else {
        printf("Unknown (0x%04x)\n", ether_type);
    }

    
 

    printf("\n--------------------------------------------------\n");
}







void print_bytes_hex(const u_char* data, int len) {
    for (int i = 0; i < len; i++) {
        printf("%02x ", data[i]);
    }
    printf("\n");
}

