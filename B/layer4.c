#include "utils.h"

void tcp(const struct tcphdr* header, int ip_header_len, int packet_length) {

    // source port
    printf("\nL4 (TCP): Src Port: ");
    print_port(ntohs(header->th_sport));

    // dest port
    printf(" | Dst Port: ");
    print_port(ntohs(header->th_dport));

    // seq and ack are 32 bit num hence ntohl
    printf(" | Seq: %u | Ack: %u\n", ntohl(header->th_seq), ntohl(header->th_ack));

    printf("Flags: [");
    if (header->th_flags & TH_SYN)
        printf("SYN ");
    if (header->th_flags & TH_ACK)
        printf("ACK ");
    if (header->th_flags & TH_FIN)
        printf("FIN ");
    if (header->th_flags & TH_RST)
        printf("RST ");
    if (header->th_flags & TH_PUSH) 
        printf("PSH ");
    if (header->th_flags & TH_URG) 
        printf("URG ");

    // works just like ip_hl must multiply value by 4 to get len in bytes
    // counts blocks of 4 bytes.
    int header_len = header->th_off * 4; 

    printf("] | Window: %d | Checksum: 0x%04x | Header Length: %d bytes\n",
        ntohs(header->th_win),     // 16 bit no.
        ntohs(header->th_sum),     // 16 bit no.
        header_len
    );


    const u_char* payload = (const u_char*)header + header_len;
    int payload_len = packet_length - (14 + ip_header_len + header_len);  // 14 is ethernet header len

    uint16_t source_port = ntohs(header->th_sport);
    uint16_t dest_port = ntohs(header->th_dport);

    if (payload_len > 0) {
        printf("\nL7 (Payload): Identified as ");
        if (source_port == 443 || dest_port == 443) 
            printf("HTTPS/TLS ");
        else if (source_port == 80 || dest_port == 80) 
            printf("HTTP ");
        else if (source_port == 53 || dest_port == 53)
            printf("DNS ");
        else 
            printf("Unknown ");
        
        printf("on port %d - %d\n", 
            (source_port == 443 || source_port == 80 || source_port == 53) ? source_port : dest_port, 
            payload_len
        );

        print_payload(payload, payload_len <= 64 ? payload_len : 64);

    } 
    

    
}

void udp(const struct udphdr* header, int ip_header_len, int packet_length) {
    printf("\nL4 (UDP): Src Port: ");
    print_port(ntohs(header->uh_sport));

    printf("| Dst Port: ");
    print_port(ntohs(header->uh_dport));

    printf("| Length: %d | Checksum: 0x%04x\n", ntohs(header->uh_ulen), ntohs(header->uh_sum));

    const u_char* payload = (const u_char*)header + 8;    // udp header has fixed size of 8 bytes
    int payload_len = packet_length - (14 + ip_header_len + 8);  // 14 is ethernet header len

    uint16_t source_port = ntohs(header->uh_sport);
    uint16_t dest_port = ntohs(header->uh_dport);

    if (payload_len > 0) {
        printf("\nL7 (Payload): Identified as ");

        if (source_port == 53 || dest_port == 53)
            printf("DNS ");
        else 
            printf("Unknown ");
        
        printf("on port %d - %d\n", 
            (source_port == 53) ? source_port : dest_port, 
            payload_len
        );

    
        print_payload(payload, payload_len <= 64 ? payload_len : 64);
    
    }
}







// llm generated code starts

void analyze_tcp_detailed(const struct tcphdr* tcp_header, int ip_header_len, int total_packet_len) {
    int tcp_header_len = tcp_header->th_off * 4;

    printf("\nLAYER 4: TCP HEADER\n");
    printf("=======================\n");

    printf("\n    Source Port: %u\n", ntohs(tcp_header->th_sport));
    printf("        Hex: "); print_bytes_hex((u_char*)&tcp_header->th_sport, 2);

    printf("\n    Destination Port: %u\n", ntohs(tcp_header->th_dport));
    printf("        Hex: "); print_bytes_hex((u_char*)&tcp_header->th_dport, 2);

    printf("\n    Sequence Number: %u\n", ntohl(tcp_header->th_seq));
    printf("        Hex: "); print_bytes_hex((u_char*)&tcp_header->th_seq, 4);

    printf("\n    Ack Number: %u\n", ntohl(tcp_header->th_ack));
    printf("        Hex: "); print_bytes_hex((u_char*)&tcp_header->th_ack, 4);

    printf("\n    Header Length: %d bytes (Raw Offset: %d * 4)\n", tcp_header_len, tcp_header->th_off);

    printf("\n    Flags: 0x%02x\n", tcp_header->th_flags);
    printf("        Decoded: [");
    if (tcp_header->th_flags & TH_SYN) printf("SYN ");
    if (tcp_header->th_flags & TH_ACK) printf("ACK ");
    if (tcp_header->th_flags & TH_FIN) printf("FIN ");
    if (tcp_header->th_flags & TH_RST) printf("RST ");
    if (tcp_header->th_flags & TH_PUSH) printf("PSH ");
    if (tcp_header->th_flags & TH_URG) printf("URG ");
    printf("]\n");

    printf("\n    Window Size: %d\n", ntohs(tcp_header->th_win));
    printf("        Hex: "); print_bytes_hex((u_char*)&tcp_header->th_win, 2);

    printf("\n    Checksum: 0x%04x\n", ntohs(tcp_header->th_sum));
    printf("        Hex: "); print_bytes_hex((u_char*)&tcp_header->th_sum, 2);

    // -- Layer 7: Payload --
    const u_char* payload = (const u_char*)tcp_header + tcp_header_len;
    int payload_len = total_packet_len - (14 + ip_header_len + tcp_header_len);
    
    if (payload_len > 0) {
        uint16_t dport = ntohs(tcp_header->th_dport);
        uint16_t sport = ntohs(tcp_header->th_sport);
        const char* proto_name = "Unknown";
        if (dport == 443 || sport == 443) proto_name = "HTTPS/TLS";
        else if (dport == 80 || sport == 80) proto_name = "HTTP";
        else if (dport == 53 || sport == 53) proto_name = "DNS";

        printf("\nLAYER 7: APPLICATION PAYLOAD\n");
        printf("===============================\n");

        printf("\n      Protocol: %s (on port %d)\n", proto_name, (dport == 443 || dport == 80 || dport == 53) ? dport : sport);
        printf("\n      Payload Length: %d bytes\n", payload_len);

        printf("\nFirst few bytes of payload: \n");
        print_payload(payload, payload_len <= 64 ? payload_len : 64);  // caplen is captured length of the packet

        printf("\n");
    }
}






void analyze_udp_detailed(const struct udphdr* udp_header, int ip_header_len, int total_packet_len) {
    printf("\nLAYER 4: UDP HEADER\n");
    printf("=======================\n");

    printf("\n    Source Port: %u\n", ntohs(udp_header->uh_sport));
    printf("        Hex: "); print_bytes_hex((u_char*)&udp_header->uh_sport, 2);

    printf("\n    Destination Port: %u\n", ntohs(udp_header->uh_dport));
    printf("        Hex: "); print_bytes_hex((u_char*)&udp_header->uh_dport, 2);

    printf("\n    Length: %u\n", ntohs(udp_header->uh_ulen));
    printf("        Hex: "); print_bytes_hex((u_char*)&udp_header->uh_ulen, 2);

    printf("\n    Checksum: 0x%04x\n", ntohs(udp_header->uh_sum));
    printf("        Hex: "); print_bytes_hex((u_char*)&udp_header->uh_sum, 2);

    // -- Layer 7: Payload --
    const u_char* payload = (const u_char*)udp_header + 8; // 8 byte UDP header
    int payload_len = total_packet_len - (14 + ip_header_len + 8);

    if (payload_len > 0) {
        uint16_t dport = ntohs(udp_header->uh_dport);
        uint16_t sport = ntohs(udp_header->uh_sport);
        const char* proto_name = "Unknown";
        if (dport == 443 || sport == 443) proto_name = "HTTPS/TLS";
        else if (dport == 80 || sport == 80) proto_name = "HTTP";
        else if (dport == 53 || sport == 53) proto_name = "DNS";

        printf("\nLAYER 7: APPLICATION PAYLOAD\n");
        printf("===============================\n");

        printf("\n    Protocol: %s\n", proto_name);
        printf("\n    Payload Length: %d bytes\n", payload_len);
        
        printf("\nFirst few bytes of payload: \n");
        print_payload(payload, payload_len <= 64 ? payload_len : 64);  // caplen is captured length of the packet

        printf("\n");
    }
}

// llm generated code ends

