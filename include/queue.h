#ifndef QUEUE_H
#define QUEUE_H

#include "common.h"

typedef struct PacketQueueNode {
    Packet pkt;
    struct PacketQueueNode *next;
} PacketQueueNode;

typedef struct {
    PacketQueueNode *front;
    PacketQueueNode *rear;
    int size;
} PacketQueue;

typedef struct {
    int *data;
    int front;
    int rear;
    int size;
    int capacity;
} IntQueue;

void pqueue_init(PacketQueue *q);
int pqueue_enqueue(PacketQueue *q, Packet pkt);
int pqueue_dequeue(PacketQueue *q, Packet *out);
int pqueue_is_empty(const PacketQueue *q);
int pqueue_size(const PacketQueue *q);
void pqueue_free(PacketQueue *q);

void iqueue_init(IntQueue *q, int initial_capacity);
int iqueue_enqueue(IntQueue *q, int val);
int iqueue_dequeue(IntQueue *q, int *out);
int iqueue_is_empty(const IntQueue *q);
void iqueue_free(IntQueue *q);

#endif /* QUEUE_H */
