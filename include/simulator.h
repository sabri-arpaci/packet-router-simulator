#ifndef SIMULATOR_H
#define SIMULATOR_H

#include "avl.h"
#include "graph.h"
#include "heap.h"
#include "queue.h"
#include "stack.h"
#include "trie.h"

typedef struct {
    Graph graph;
    AVLTree firewall;
    UndoStack undo_stack;
    Trie routing_table;
    PacketHeap qos_heap;
    PacketQueue std_queue;
    PacketLog *logs;
    int log_count;
    int log_capacity;
} SimContext;

typedef struct {
    int n_packets;
    double avl_ms;
    double trie_ms;
    double quicksort_ms;
    double mergesort_ms;
    double binsearch_ms;
    int fw_hits;
    int trie_hits;
    int bs_hits;
} BenchResult;

void sim_init(SimContext *ctx);
int sim_load_all(SimContext *ctx, const char *data_dir);
void sim_free(SimContext *ctx);

int sim_add_firewall_rule(SimContext *ctx, FirewallRule rule);
int sim_remove_firewall_rule(SimContext *ctx, uint32_t ip, int port);
int sim_undo_firewall(SimContext *ctx, UndoEntry *undone_out);

int sim_enqueue_packet(SimContext *ctx, Packet pkt);
void sim_process_single_packet(SimContext *ctx, const Packet *pkt, PacketLog *out_log, int verbose);
int sim_run_queued(SimContext *ctx, int verbose);
void sim_clear_logs(SimContext *ctx);

/**
 * Benchmark olcumlerini yapar ve sonucu out'a yazar (ekrana basmaz).
 * Basariliysa 1, bellek hatasinda 0 doner.
 */
int sim_measure_benchmark(const SimContext *ctx, int n_packets, BenchResult *out);
void sim_run_benchmark(const SimContext *ctx, int n_packets);
void sim_print_complexity_table(void);

#endif /* SIMULATOR_H */
