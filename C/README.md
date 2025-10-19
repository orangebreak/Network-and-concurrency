# Bakery Simulation

A multi-threaded bakery simulation implemented in C using POSIX threads and semaphores to model customer-chef interactions with proper synchronization.

## Overview

This program simulates a bakery shop where:
- Customers arrive, sit on a sofa, order cakes, pay, and leave
- Chefs bake cakes and accept payments
- Various capacity constraints are enforced (shop capacity, sofa seats, number of chefs, payment machine)

## Features

- **Multi-threaded Design**: Separate threads for customers, chefs, and a clock
- **Synchronization**: Uses semaphores and mutexes for proper coordination
- **Realistic Timing**: Simulated time system with configurable tick rate
- **Capacity Management**: 
  - Shop capacity: 25 customers
  - Sofa capacity: 4 seats
  - Number of chefs: 4
  - Payment machine: 1 (shared resource)

## Program Flow

### Customer Lifecycle
1. **Enter** - Customer enters the shop (if capacity allows)
2. **Sit** - Customer sits on sofa (if seats available)
3. **Request Cake** - Customer requests a cake from an available chef
4. **Wait** - Customer waits for cake to be baked (2 time units)
5. **Pay** - Customer pays using the payment machine
6. **Leave** - Customer leaves, freeing up shop and sofa capacity

### Chef Behavior
1. Wait for cake orders
2. Bake cake for customer (2 time units)
3. Wait for customer payment
4. Accept payment using payment machine (2 time units)
5. Repeat for next customer

## Input Format

The program reads customer arrival information from standard input:

```
<time> Customer <id>
<time> Customer <id>
...
```

Example:
```
0 Customer 1
1 Customer 2
2 Customer 3
```

## Output Format

The program outputs timestamped events:

```
<time> <role> <id> <action>
```

Example output:
```
0 Customer 1 enters
1 Customer 1 sits
2 Customer 1 Requests cake
2 chef 1 bakes for Customer 1
4 Customer 1 pays
4 Chef 1 accepts payment for Customer 1
6 Customer 1 leaves
```

## Compilation

```bash
gcc -o bakery main.c -lpthread
```

## Usage

```bash
./bakery < input.txt
```

Or with direct input:
```bash
echo -e "0 Customer 1\n2 Customer 2" | ./bakery
```

## Synchronization Primitives

- `shop_capacity`: Semaphore limiting total customers in shop (25)
- `sofa_seats`: Semaphore limiting customers on sofa (4)
- `free_chefs`: Semaphore tracking available chefs (4)
- `cakes_to_bake`: Semaphore for order queue
- `payment_machine`: Mutex for payment processing (1)
- `order_queue`: Array of order structures for customer-chef coordination

## Technical Details

### Time Simulation
- The program uses a clock thread that increments time every `TICK_MS` milliseconds (default: 10ms)
- Customers and chefs use `wait_until()` to synchronize their actions with simulated time
- All actions are logged with their corresponding timestamp

### Order Queue
- Fixed size of 4 slots (matching number of chefs)
- Each slot contains:
  - Customer ID
  - Semaphore for cake readiness
  - Semaphore for payment completion
  - Semaphore for payment acceptance

## Constants

```c
#define SOFA_CAPACITY 4
#define SHOP_CAPACITY 25
#define MAX_CUSTOMERS 10000000
```

## Dependencies

- POSIX threads (`pthread.h`)
- POSIX semaphores (`semaphore.h`)
- Standard C library

## Notes

- The simulation starts at the earliest customer arrival time
- All threads are properly synchronized to avoid race conditions
- The clock thread stops gracefully after all customers are served
- Chef threads are signaled to exit after all customer threads complete

## Author

Part of Operating Systems coursework (OSN MP2)
