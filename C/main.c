#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <semaphore.h>

#define SOFA_CAPACITY 4
#define SHOP_CAPACITY 25
#define MAX_CUSTOMERS 10000000


sem_t shop_capacity;
sem_t sofa_seats;
sem_t free_chefs;
sem_t cakes_to_bake;
sem_t payment_machine;

int current_time = 0;
int active_customers = 0;

// customer data struct
struct customer {
    int id;
    int arrival_time;
};


struct order {
    int customer_id;
    sem_t cake_ready;
    sem_t payment_done;
    sem_t payment_accepted;
};

struct order order_queue[4];
sem_t free_slots;

void print_action(int time, char* role, int id, char* action) {

    printf("%d %s %d %s\n", time, role, id, action);
    fflush(stdout); 

}




pthread_mutex_t time_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t time_cv = PTHREAD_COND_INITIALIZER;
pthread_mutex_t order_mutex = PTHREAD_MUTEX_INITIALIZER;

int stop_clock = 0;
/* real milliseconds per logical second (small so sim is fast) */
const int TICK_MS = 10;




void* clock_thread_fn(void* arg) {
    while(1) {
        usleep(TICK_MS * 1000);

        pthread_mutex_lock(&time_mutex);

        // if the clock has to be stopped then
        if (stop_clock) {
            pthread_mutex_unlock(&time_mutex);
            break;
        }

        current_time++;
        pthread_cond_broadcast(&time_cv);
        pthread_mutex_unlock(&time_mutex);
    }

    return NULL;
    
}




void wait_until(int target_time) {
    pthread_mutex_lock(&time_mutex);
    while (current_time < target_time) {
        pthread_cond_wait(&time_cv, &time_mutex);
    }
    pthread_mutex_unlock(&time_mutex);

}


int get_time() {
    pthread_mutex_lock(&time_mutex);
    int time = current_time;
    pthread_mutex_unlock(&time_mutex);

    return time;
}


void* customer_actions(void* arg) {
    int id = *(int*)arg;
    free(arg);
    int start;
    // entering the shop
    sem_wait(&shop_capacity);

    start = get_time();
    print_action(start, "Customer", id, "enters");
    wait_until(start + 1);
    
    // siting of sofa
    sem_wait(&sofa_seats);

    start = get_time();
    print_action(start, "Customer", id, "sits");
    wait_until(start + 1);

    // requesting cake
    sem_wait(&free_chefs);
    sem_wait(&free_slots);

    int my_slot = -1;
    pthread_mutex_lock(&order_mutex);
    for (int i = 0; i < 4; i++) {
        if (order_queue[i].customer_id == -1) {
            order_queue[i].customer_id = id;
            my_slot = i; // Remember which slot is ours
            break;
        }
    }
    pthread_mutex_unlock(&order_mutex);

    start = get_time();
    print_action(start, "Customer", id, "Requests cake");
    wait_until(start + 1);
    sem_post(&cakes_to_bake);

    sem_wait(&order_queue[my_slot].cake_ready);

    start = get_time();
    // cake is ready customer will pay now 
    print_action(start, "Customer", id, "pays");
    wait_until(start + 1);
    
    sem_post(&order_queue[my_slot].payment_done);
    // wait for the chef to accept the payment and signal back
    sem_wait(&order_queue[my_slot].payment_accepted);

    // customer leaves
    start = get_time();
    
    print_action(start, "Customer", id, "leaves");
    
    sem_post(&sofa_seats);      // release the sofa seat
    sem_post(&shop_capacity);   // release the spot in the shop

    return NULL;
}







void* chef_actions(void* arg) {
    int id = *(int*)arg;
    free(arg);

    while (1) {
        sem_wait(&cakes_to_bake);

        // if main requested stop, exit loop 
        pthread_mutex_lock(&time_mutex);
        int should_stop = stop_clock;
        pthread_mutex_unlock(&time_mutex);
        if (should_stop) break;
        // ----

        int customer_id, slot;

        pthread_mutex_lock(&order_mutex);
        for (int i = 0; i < 4; i++) {
            // Find a slot that is claimed but not yet being baked for
            if (order_queue[i].customer_id > -1) {
                customer_id = order_queue[i].customer_id;
                slot = i;
                order_queue[i].customer_id = -2;
                break;
            }
        }
        pthread_mutex_unlock(&order_mutex);
        
        int t = get_time();
        printf("%d chef %d bakes for Customer %d\n", t, id, customer_id);
        wait_until(t + 2);

        sem_post(&order_queue[slot].cake_ready);

        // wait for the customer to pay
        sem_wait(&order_queue[slot].payment_done);
        sem_wait(&payment_machine);

        t = get_time();
        printf("%d Chef %d accepts payment for Customer %d\n", t, id, customer_id);
        fflush(stdout);
        wait_until(t + 2);
        sem_post(&order_queue[slot].payment_accepted); 
        sem_post(&payment_machine);

        pthread_mutex_lock(&order_mutex);
        order_queue[slot].customer_id = -1;
        pthread_mutex_unlock(&order_mutex);

        // signal to customer they can leave 
        
        sem_post(&free_slots);
        // Chef is now free for the next order
        sem_post(&free_chefs);
    }
    return NULL;

}





int main() {
    struct customer customer_list[100];
    int total_customers = 0;
    int first_arrival_time = -1;
    
    sem_init(&free_slots, 0, 4);
    sem_init(&free_chefs, 0, 4);
    sem_init(&cakes_to_bake, 0, 0);
    sem_init(&payment_machine, 0, 1);

    for (int i = 0; i < 4; i++) {
        order_queue[i].customer_id = -1; // -1 means the slot is free
        sem_init(&order_queue[i].cake_ready, 0, 0); // init pager to 0
        sem_init(&order_queue[i].payment_accepted, 0, 0); // init pager to 0
        sem_init(&order_queue[i].payment_done, 0, 0);
    }

    pthread_t chef_threads[4];
    for (int i = 0; i < 4; i++) {
        int* chef_id = malloc(sizeof(int));
        *chef_id = i + 1;
        pthread_create(&chef_threads[i], NULL, chef_actions, chef_id);
    }

    while(scanf("%d Customer %d", &customer_list[total_customers].arrival_time, &customer_list[total_customers].id) == 2) {
        
        if (first_arrival_time == -1) {
            first_arrival_time = customer_list[total_customers].arrival_time;
        } else if (customer_list[total_customers].arrival_time < first_arrival_time) {
            first_arrival_time = customer_list[total_customers].arrival_time;
        }

        total_customers++;
    }


    pthread_mutex_lock(&time_mutex);
    current_time = first_arrival_time;
    pthread_mutex_unlock(&time_mutex);

    sem_init(&shop_capacity, 0, SHOP_CAPACITY);
    sem_init(&sofa_seats, 0, SOFA_CAPACITY);

    pthread_t clock;
    stop_clock = 0;
    pthread_create(&clock, NULL, clock_thread_fn, NULL);

    pthread_t customer_threads[MAX_CUSTOMERS];
    for (int j = 0; j < total_customers; j++) {
        wait_until(customer_list[j].arrival_time);

        int* customer_id = malloc(sizeof(int));

        *customer_id = customer_list[j].id;

        pthread_create(&customer_threads[j], NULL, customer_actions, customer_id);
    }

    for (int j = 0; j < total_customers; ++j) {
        pthread_join(customer_threads[j], NULL);
    }



    /* stop the clock thread cleanly */
    pthread_mutex_lock(&time_mutex);
    stop_clock = 1;
    pthread_cond_broadcast(&time_cv);  /* wake up clock if waiting */
    pthread_mutex_unlock(&time_mutex);
    pthread_join(clock, NULL);


    for (int k = 0; k < 4; ++k) sem_post(&cakes_to_bake);

    /* join chef threads */
    for (int k = 0; k < 4; ++k) pthread_join(chef_threads[k], NULL);

    sem_destroy(&shop_capacity);
    sem_destroy(&sofa_seats);
    sem_destroy(&free_chefs);
    sem_destroy(&cakes_to_bake);
    sem_destroy(&payment_machine);

    return 0;
} 