#ifndef UTILS_H
#define UTILS_H

#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <netinet/if_ether.h>
#include <net/if_arp.h>
#include <arpa/inet.h>
#include <signal.h>
#include <ctype.h>
#include <string.h>
#include <time.h>

#define MAX_PACKETS_STORED 10000

struct packet_store {
    struct pcap_pkthdr header;
    u_char data[2048];
};

// global variables declarations
extern struct packet_store packets[MAX_PACKETS_STORED];
extern int packet_count;
extern int flag;
extern pcap_t* handle;

// function declarations from print.c
void print_payload(const u_char* payload, int len);
void print_port(uint16_t port);
void print_packet_info(int packet_id, const struct pcap_pkthdr* pkthdr, const u_char *packet_data);
void print_bytes_hex(const u_char* data, int len);

// function declarations from layer3.c
void handle_ipv4(const struct ip* ip_header, int total_packet_len);
void handle_ipv6(const struct ip6_hdr* ipv6_header, int total_packet_len);
void handle_arp(const struct ether_arp* arp_header);

// function declarations from layer4.c
void tcp(const struct tcphdr* header, int ip_header_len, int packet_length);
void udp(const struct udphdr* header, int ip_header_len, int packet_length);
void analyze_tcp_detailed(const struct tcphdr* tcp_header, int ip_header_len, int total_packet_len);
void analyze_udp_detailed(const struct udphdr* udp_header, int ip_header_len, int total_packet_len);

// function declarations from analyze.c
void analyze(int id, struct packet_store* packet);
void inspect_session();

// function declarations from main.c
void packet_handler(u_char* id, const struct pcap_pkthdr* pkthdr, const u_char *packet_data);
void start_sniffing(const char* name, const char* filter_string);
void signal_handler(int sig);

#endif 