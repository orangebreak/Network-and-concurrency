# Packet Sniffer Project

A network packet sniffer built in C using libpcap library. This tool captures and analyzes network packets, providing detailed information about Layer 2, Layer 3, Layer 4, and Layer 7 protocols.

## Features

- **Live Packet Capture**: Capture packets from any network interface
- **Protocol Support**: IPv4, IPv6, TCP, UDP, ARP, HTTP, HTTPS, DNS
- **Layer-by-Layer Analysis**: Detailed breakdown of packet headers at each OSI layer
- **Filtering**: Built-in filters for HTTP, HTTPS, DNS, ARP, TCP, and UDP
- **Session Management**: Store and inspect captured packets from previous sessions
- **Hex Dump**: View raw packet data in hexadecimal format

## Prerequisites

- **Operating System**: macOS, Linux, or Unix-like system
- **Compiler**: GCC (GNU Compiler Collection)
- **Library**: libpcap development library

### Installing libpcap

**On macOS:**
```bash
# libpcap is usually pre-installed on macOS
# If needed, install via Homebrew:
brew install libpcap
```

**On Ubuntu/Debian:**
```bash
sudo apt-get update
sudo apt-get install libpcap-dev
```

**On Fedora/RHEL:**
```bash
sudo yum install libpcap-devel
```

## Building the Project

### Quick Build
```bash
make
```

### Other Make Targets
```bash
make clean      # Remove build artifacts
make rebuild    # Clean and rebuild everything
make run        # Build and run the program (requires sudo)
make help       # Display available targets
```

## Usage

### Running the Program
The program requires root/administrator privileges to capture network packets:

```bash
sudo ./packet_sniffer
```

### Interface Selection
When you run the program, it will:
1. List all available network interfaces
2. Prompt you to select an interface

### Main Menu Options
1. **Start Sniffing (All Packets)**: Capture all packets without filtering
2. **Start Sniffing (With Filters)**: Capture packets with specific protocol filters
   - HTTP (port 80)
   - HTTPS (port 443)
   - DNS (port 53)
   - ARP
   - TCP
   - UDP
3. **Inspect Last Session**: Review and analyze packets from the previous capture session
4. **Exit C-Shark**: Quit the program

### Stopping Capture
Press `Ctrl+C` to stop packet capture and return to the main menu.

## Project Structure

```
B/
├── Makefile           # Build configuration
├── README.md          # This file
├── utils.h            # Header file with all declarations
├── main.c             # Main program and interface selection
├── print.c            # Packet printing and display functions
├── layer3.c           # Layer 3 (Network layer) protocol handlers
├── layer4.c           # Layer 4 (Transport layer) protocol handlers
└── analyze.c          # Detailed packet analysis functions
```

## Code Organization

- **utils.h**: Contains all function declarations, struct definitions, and includes
- **main.c**: Entry point, interface selection, and main menu loop
- **print.c**: Functions for printing packet information and hex dumps
- **layer3.c**: Handles IPv4, IPv6, and ARP packet processing
- **layer4.c**: Handles TCP and UDP packet processing
- **analyze.c**: Provides detailed packet analysis for inspection mode

## Example Output

```
Packet #1 | Timestamp: Sat Oct 19 15:53:45 2024 | Length: 74 bytes 

L2 (Ethernet): DST MAC: ff:ff:ff:ff:ff:ff | Src MAC: aa:bb:cc:dd:ee:ff |
EtherType: ARP (0x0806)

L3 (ARP): Operation: Request (1) | Sender IP: 192.168.1.100 | Target IP: 192.168.1.1
...
```

## Troubleshooting

### Permission Denied
If you get a permission error, make sure to run the program with sudo:
```bash
sudo ./packet_sniffer
```

### No Interfaces Found
Make sure your network interface is active and you have proper permissions.

### Compilation Errors
Ensure libpcap-dev is installed:
```bash
# macOS
brew install libpcap

# Linux
sudo apt-get install libpcap-dev
```

## Notes

- The program stores up to 10,000 packets in memory during a capture session
- Packet data is truncated to 2048 bytes per packet for storage
- Some network interfaces may require special permissions to capture packets

## License

This project is for educational purposes.

## Author

Built for Operating Systems course project at IIIT
