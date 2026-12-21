#include "queue.h"

void pqueue_init(PacketQueue *q) {
    if (!q) {
        return;
    }
    q->front = NULL;
    q->rear = NULL;
    q->size = 0;
}

int pqueue_enqueue(PacketQueue *q, Packet pkt) {
    if (!q) {
        return 0;
    }
    PacketQueueNode *node = (PacketQueueNode *)malloc(sizeof(PacketQueueNode));
    if (!node) {
        return 0;
    }
    node->pkt = pkt;
    node->next = NULL;

    if (!q->rear) {
        q->front = node;
        q->rear = node;
    } else {
        q->rear->next = node;
        q->rear = node;
    }
    q->size++;
    return 1;
}

int pqueue_dequeue(PacketQueue *q, Packet *out) {
    if (!q || !q->front) {
        return 0;
    }
    PacketQueueNode *temp = q->front;
    if (out) {
        *out = temp->pkt;
    }
    q->front = temp->next;
    if (!q->front) {
        q->rear = NULL;
    }
    free(temp);
    q->size--;
    return 1;
}

int pqueue_is_empty(const PacketQueue *q) {
    return (!q || q->size == 0);
}

int pqueue_size(const PacketQueue *q) {
    return q ? q->size : 0;
}

void pqueue_free(PacketQueue *q) {
    if (!q) {
        return;
    }
    PacketQueueNode *curr = q->front;
    while (curr) {
        PacketQueueNode *next = curr->next;
        free(curr);
        curr = next;
    }
    q->front = NULL;
    q->rear = NULL;
    q->size = 0;
}

void iqueue_init(IntQueue *q, int initial_capacity) {
    if (!q) {
        return;
    }
    if (initial_capacity < 8) {
        initial_capacity = 8;
    }
    q->data = (int *)malloc((size_t)initial_capacity * sizeof(int));
    q->front = 0;
    q->rear = 0;
    q->size = 0;
    q->capacity = q->data ? initial_capacity : 0;
}

static int iqueue_grow(IntQueue *q) {
    int new_cap = (q->capacity == 0) ? 16 : q->capacity * 2;
    int *new_data = (int *)malloc((size_t)new_cap * sizeof(int));
    if (!new_data) {
        return 0;
    }
    for (int i = 0; i < q->size; i++) {
        new_data[i] = q->data[(q->front + i) % q->capacity];
    }
    free(q->data);
    q->data = new_data;
    q->front = 0;
    q->rear = q->size;
    q->capacity = new_cap;
    return 1;
}

int iqueue_enqueue(IntQueue *q, int val) {
    if (!q) {
        return 0;
    }
    if (q->size >= q->capacity) {
        if (!iqueue_grow(q)) {
            return 0;
        }
    }
    q->data[q->rear] = val;
    q->rear = (q->rear + 1) % q->capacity;
    q->size++;
    return 1;
}

int iqueue_dequeue(IntQueue *q, int *out) {
    if (!q || q->size <= 0) {
        return 0;
    }
    if (out) {
        *out = q->data[q->front];
    }
    q->front = (q->front + 1) % q->capacity;
    q->size--;
    return 1;
}

int iqueue_is_empty(const IntQueue *q) {
    return (!q || q->size <= 0);
}

void iqueue_free(IntQueue *q) {
    if (!q) {
        return;
    }
    free(q->data);
    q->data = NULL;
    q->front = 0;
    q->rear = 0;
    q->size = 0;
    q->capacity = 0;
}
