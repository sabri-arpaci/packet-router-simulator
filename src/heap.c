#include "heap.h"

#define INITIAL_HEAP_CAP 16

static int packet_less(const Packet *a, const Packet *b) {
    if (a->priority != b->priority) {
        return a->priority < b->priority;
    }
    return a->id < b->id;
}

void pheap_init(PacketHeap *h) {
    if (!h) {
        return;
    }
    h->data = NULL;
    h->size = 0;
    h->capacity = 0;
}

int pheap_push(PacketHeap *h, Packet pkt) {
    if (!h) {
        return 0;
    }
    if (h->size >= h->capacity) {
        int new_cap = (h->capacity == 0) ? INITIAL_HEAP_CAP : h->capacity * 2;
        Packet *grown = (Packet *)realloc(h->data, (size_t)new_cap * sizeof(Packet));
        if (!grown) {
            return 0;
        }
        h->data = grown;
        h->capacity = new_cap;
    }

    int idx = h->size++;
    h->data[idx] = pkt;

    while (idx > 0) {
        int parent = (idx - 1) / 2;
        if (packet_less(&h->data[idx], &h->data[parent])) {
            Packet tmp = h->data[idx];
            h->data[idx] = h->data[parent];
            h->data[parent] = tmp;
            idx = parent;
        } else {
            break;
        }
    }
    return 1;
}

int pheap_pop(PacketHeap *h, Packet *out) {
    if (!h || h->size <= 0) {
        return 0;
    }
    if (out) {
        *out = h->data[0];
    }
    h->size--;
    if (h->size > 0) {
        h->data[0] = h->data[h->size];
        int idx = 0;
        while (1) {
            int left = 2 * idx + 1;
            int right = 2 * idx + 2;
            int smallest = idx;

            if (left < h->size && packet_less(&h->data[left], &h->data[smallest])) {
                smallest = left;
            }
            if (right < h->size && packet_less(&h->data[right], &h->data[smallest])) {
                smallest = right;
            }
            if (smallest == idx) {
                break;
            }
            Packet tmp = h->data[idx];
            h->data[idx] = h->data[smallest];
            h->data[smallest] = tmp;
            idx = smallest;
        }
    }
    return 1;
}

int pheap_is_empty(const PacketHeap *h) {
    return (!h || h->size <= 0);
}

int pheap_size(const PacketHeap *h) {
    return h ? h->size : 0;
}

void pheap_free(PacketHeap *h) {
    if (!h) {
        return;
    }
    free(h->data);
    h->data = NULL;
    h->size = 0;
    h->capacity = 0;
}

void dheap_init(DijkstraHeap *h) {
    if (!h) {
        return;
    }
    h->data = NULL;
    h->size = 0;
    h->capacity = 0;
}

int dheap_push(DijkstraHeap *h, int node, double dist) {
    if (!h) {
        return 0;
    }
    if (h->size >= h->capacity) {
        int new_cap = (h->capacity == 0) ? INITIAL_HEAP_CAP : h->capacity * 2;
        DijkstraHeapItem *grown =
            (DijkstraHeapItem *)realloc(h->data, (size_t)new_cap * sizeof(DijkstraHeapItem));
        if (!grown) {
            return 0;
        }
        h->data = grown;
        h->capacity = new_cap;
    }

    int idx = h->size++;
    h->data[idx].node = node;
    h->data[idx].dist = dist;

    while (idx > 0) {
        int parent = (idx - 1) / 2;
        if (h->data[idx].dist < h->data[parent].dist) {
            DijkstraHeapItem tmp = h->data[idx];
            h->data[idx] = h->data[parent];
            h->data[parent] = tmp;
            idx = parent;
        } else {
            break;
        }
    }
    return 1;
}

int dheap_pop(DijkstraHeap *h, int *node_out, double *dist_out) {
    if (!h || h->size <= 0) {
        return 0;
    }
    if (node_out) {
        *node_out = h->data[0].node;
    }
    if (dist_out) {
        *dist_out = h->data[0].dist;
    }
    h->size--;
    if (h->size > 0) {
        h->data[0] = h->data[h->size];
        int idx = 0;
        while (1) {
            int left = 2 * idx + 1;
            int right = 2 * idx + 2;
            int smallest = idx;

            if (left < h->size && h->data[left].dist < h->data[smallest].dist) {
                smallest = left;
            }
            if (right < h->size && h->data[right].dist < h->data[smallest].dist) {
                smallest = right;
            }
            if (smallest == idx) {
                break;
            }
            DijkstraHeapItem tmp = h->data[idx];
            h->data[idx] = h->data[smallest];
            h->data[smallest] = tmp;
            idx = smallest;
        }
    }
    return 1;
}

int dheap_is_empty(const DijkstraHeap *h) {
    return (!h || h->size <= 0);
}

void dheap_free(DijkstraHeap *h) {
    if (!h) {
        return;
    }
    free(h->data);
    h->data = NULL;
    h->size = 0;
    h->capacity = 0;
}
