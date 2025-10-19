# Makefile for packet sniffer project

# Compiler and flags
CC = gcc
CFLAGS = -Wall -Wextra -g
LDFLAGS = -lpcap

# Target executable
TARGET = packet_sniffer

# Source files
SRCS = main.c print.c layer3.c layer4.c analyze.c

# Object files
OBJS = $(SRCS:.c=.o)

# Header files
HEADERS = utils.h

# Default target
all: $(TARGET)

# Link object files to create executable
$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJS) $(LDFLAGS)
	@echo "Build complete: $(TARGET)"

# Compile source files to object files
%.o: %.c $(HEADERS)
	$(CC) $(CFLAGS) -c $< -o $@

# Clean build artifacts
clean:
	rm -f $(OBJS) $(TARGET)
	@echo "Clean complete"

# Run the program (requires sudo for packet capture)
run: $(TARGET)
	sudo ./$(TARGET)

# Rebuild everything
rebuild: clean all

# Help target
help:
	@echo "Available targets:"
	@echo "  all      - Build the project (default)"
	@echo "  clean    - Remove build artifacts"
	@echo "  run      - Build and run the program (requires sudo)"
	@echo "  rebuild  - Clean and rebuild everything"
	@echo "  help     - Display this help message"

.PHONY: all clean run rebuild help
