#ifndef HEAP_H
#define HEAP_H

#include "common.h"

typedef struct {
    Packet *data;
    int size;
    int capacity;
} PacketHeap;

typedef struct {
    int node;
    double dist;
} DijkstraHeapItem;

typedef struct {
    DijkstraHeapItem *data;
    int size;
    int capacity;
} DijkstraHeap;

void pheap_init(PacketHeap *h);
int pheap_push(PacketHeap *h, Packet pkt);
int pheap_pop(PacketHeap *h, Packet *out);
int pheap_is_empty(const PacketHeap *h);
int pheap_size(const PacketHeap *h);
void pheap_free(PacketHeap *h);

void dheap_init(DijkstraHeap *h);
int dheap_push(DijkstraHeap *h, int node, double dist);
int dheap_pop(DijkstraHeap *h, int *node_out, double *dist_out);
int dheap_is_empty(const DijkstraHeap *h);
void dheap_free(DijkstraHeap *h);

#endif /* HEAP_H */
