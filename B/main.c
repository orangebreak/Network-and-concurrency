#include "utils.h"

// Global variables definition
struct packet_store packets[MAX_PACKETS_STORED];
int packet_count = 0;
int flag = 0;
pcap_t* handle = NULL;




void packet_handler(u_char* id, const struct pcap_pkthdr* pkthdr, const u_char *packet_data) {
    
    if (packet_count < MAX_PACKETS_STORED) {
        if (pkthdr->caplen <= 2048) {
            packets[packet_count].header = *pkthdr;
            // memeory copy memcpy(destination, source, bytes to copy)
            memcpy(packets[packet_count].data, packet_data, pkthdr->caplen);
            packet_count++;
        }
    }

    int* packet_id = (int*)id;
    (*packet_id)++;

    print_packet_info(*packet_id, pkthdr, packet_data);
}




void start_sniffing(const char* name, const char* filter_string) {
    packet_count = 0;   // clears prev session packets
    flag = 1;     // we have sniffed atleast once
    
    
    char e_buffer[PCAP_ERRBUF_SIZE];

    // pointer to struct bpf_program. container for compiled filter string
    struct bpf_program f;   
    // netmask is used to tell which part of an IP address is the network and which part is the host
    bpf_u_int32 netmask = 0;  // not needed for simple filters hence set to zero 

    handle = pcap_open_live(name, 65535, 1, 1000, e_buffer);

    if (filter_string != NULL && strlen(filter_string) > 0) {
        pcap_compile(handle, &f, filter_string, 0, netmask);  // compile the filter
        pcap_setfilter(handle, &f);  // apply the compiled filter
        
        pcap_freecode(&f);
    }

    int packet_id = 0;
    pcap_loop(handle, -1, packet_handler, (u_char*)&packet_id);

    pcap_close(handle);
}



void signal_handler(int sig) {
    if (sig == SIGINT) {
        if (handle != NULL)
            pcap_breakloop(handle);
        else
            return;

        printf("\nStopping the capture...\n");
    }
}




int main() {
    pcap_if_t* head;
    pcap_if_t* temp;     // to iterate thru the linked list 

    int i = 1;          // nic no.
    int choice;         // the nic selected
    char e_buffer[PCAP_ERRBUF_SIZE]; // Error buffer


    pcap_findalldevs(&head, e_buffer);

    temp = head;
    while (temp != NULL) {
        
        if (temp->description) 
            printf("%d. %s(%s)\n", i++, temp->name, temp->description);
        else {
            printf("%d. %s\n", i++, temp->name);
        }
        temp = temp->next;
    }


    printf("\nSelect an interface to sniff:\n");

    scanf("%d", &choice);

    if (choice < 1 || choice > i) {
        printf("Invalid selection.\n");
        return 1;
    }

    while (getchar() != '\n'); 

    temp = head;

    for (int j = 0; j < choice - 1; j++) {
        temp = temp->next;
    }
    
    printf("\nInterface %s selected. What's next?\n", temp->name);



    signal(SIGINT, signal_handler);

    while (1) {
        int choice = 0;
        char input[100];


        printf("\n1. Start Sniffing (All Packets)\n");
        printf("2. Start Sniffing (With Filters)\n");
        printf("3. Inspect Last Session\n");
        printf("4. Exit C-Shark\n");

        printf("\nenter choice: \n");


        if (fgets(input, sizeof(input), stdin) == NULL) {
            printf("\nEOF detected. Exiting...\n");
            break;
        }

        if (sscanf(input, "%d", &choice) != 1) {
            printf("Invalid input. Please enter a number.\n");
            continue; 
        }


        

        if (choice == 1) {
            printf("\nstarted sniffing %s ...\n", temp->name);
            start_sniffing(temp->name, NULL);
        } else if (choice == 2) {
            
            char* filter_string = "";

            int filter_choice;
            printf("\nSelect a Filter:\n");
            printf("1. HTTP\n");
            printf("2. HTTPS\n");
            printf("3. DNS\n");
            printf("4. ARP\n");
            printf("5. TCP\n");
            printf("6. UDP\n");
            printf("Enter filter choice(1-6): ");
            
            // llm generated code starts (for input)
            char filter_input[10];
            if (fgets(filter_input, sizeof(filter_input), stdin) == NULL) {
                printf("\nEOF detected. Exiting...\n");
                break; // Exit main loop on Ctrl+D
            }

            if (sscanf(filter_input, "%d", &filter_choice) != 1) {
                printf("Invalid filter choice. Capturing all packets.\n");
                filter_choice = -1; // Set to an invalid choice
            }

            // llm generated code ends (for input)

            if (filter_choice == 1) {
                filter_string = "tcp port 80";
            } else if (filter_choice == 2) {
                filter_string = "tcp port 443";
            } else if (filter_choice == 3) {
                filter_string = "port 53";
            } else if (filter_choice == 4) {
                filter_string = "arp";
            } else if (filter_choice == 5) {
                filter_string = "tcp";
            } else if (filter_choice == 6) {
                filter_string = "udp";
            } else {}

            printf("\nstarted sniffing %s ...\n", temp->name);
            start_sniffing(temp->name, filter_string);

        } else if (choice == 3) {
            if (flag) {
                inspect_session();
            } else {
                printf("\nNo session has been run so far.\n");
            }
        } else if (choice == 4) 
            break;
        else {}

    }

    pcap_freealldevs(head); // Free the list before exiting
    
    return 0;
}

