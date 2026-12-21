#include "simulator.h"
#include "csv_io.h"
#include "sort_search.h"

void sim_init(SimContext *ctx) {
    if (!ctx) {
        return;
    }
    graph_init(&ctx->graph);
    avl_init(&ctx->firewall);
    stack_init(&ctx->undo_stack);
    trie_init(&ctx->routing_table);
    pheap_init(&ctx->qos_heap);
    pqueue_init(&ctx->std_queue);
    ctx->logs = NULL;
    ctx->log_count = 0;
    ctx->log_capacity = 0;
}

int sim_load_all(SimContext *ctx, const char *data_dir) {
    if (!ctx || !data_dir) {
        return 0;
    }
    char path[260];

    snprintf(path, sizeof(path), "%s/routers.csv", data_dir);
    if (csv_load_routers(&ctx->graph, path) <= 0) {
        return 0;
    }

    snprintf(path, sizeof(path), "%s/links.csv", data_dir);
    if (csv_load_links(&ctx->graph, path) < 0) {
        return 0;
    }

    snprintf(path, sizeof(path), "%s/routes.csv", data_dir);
    if (csv_load_routes(&ctx->routing_table, path) < 0) {
        return 0;
    }

    snprintf(path, sizeof(path), "%s/firewall.csv", data_dir);
    if (csv_load_firewall(&ctx->firewall, path) < 0) {
        return 0;
    }

    return 1;
}

void sim_free(SimContext *ctx) {
    if (!ctx) {
        return;
    }
    graph_free(&ctx->graph);
    avl_free(&ctx->firewall);
    stack_free(&ctx->undo_stack);
    trie_free(&ctx->routing_table);
    pheap_free(&ctx->qos_heap);
    pqueue_free(&ctx->std_queue);
    free(ctx->logs);
    ctx->logs = NULL;
    ctx->log_count = 0;
    ctx->log_capacity = 0;
}

void sim_clear_logs(SimContext *ctx) {
    if (!ctx) {
        return;
    }
    ctx->log_count = 0;
}

static int append_log(SimContext *ctx, const PacketLog *entry) {
    if (ctx->log_count >= ctx->log_capacity) {
        int new_cap = (ctx->log_capacity == 0) ? 32 : ctx->log_capacity * 2;
        PacketLog *grown = (PacketLog *)realloc(ctx->logs, (size_t)new_cap * sizeof(PacketLog));
        if (!grown) {
            return 0;
        }
        ctx->logs = grown;
        ctx->log_capacity = new_cap;
    }
    ctx->logs[ctx->log_count++] = *entry;
    return 1;
}

int sim_add_firewall_rule(SimContext *ctx, FirewallRule rule) {
    if (!ctx) {
        return 0;
    }
    const FirewallRule *existing = avl_search(&ctx->firewall, rule.ip, rule.port);
    FirewallRule prev_copy;
    int had_existing = 0;
    if (existing) {
        prev_copy = *existing;
        had_existing = 1;
    }

    int updated = 0;
    if (!avl_insert(&ctx->firewall, rule, &updated)) {
        return 0;
    }

    if (had_existing) {
        UndoEntry e = {UNDO_DELETE, prev_copy};
        stack_push(&ctx->undo_stack, e);
    } else {
        UndoEntry e = {UNDO_ADD, rule};
        stack_push(&ctx->undo_stack, e);
    }
    return 1;
}

int sim_remove_firewall_rule(SimContext *ctx, uint32_t ip, int port) {
    if (!ctx) {
        return 0;
    }
    FirewallRule deleted;
    if (!avl_delete(&ctx->firewall, ip, port, &deleted)) {
        return 0;
    }
    UndoEntry e = {UNDO_DELETE, deleted};
    stack_push(&ctx->undo_stack, e);
    return 1;
}

int sim_undo_firewall(SimContext *ctx, UndoEntry *undone_out) {
    if (!ctx) {
        return 0;
    }
    UndoEntry entry;
    if (!stack_pop(&ctx->undo_stack, &entry)) {
        return 0;
    }
    if (entry.type == UNDO_ADD) {
        avl_delete(&ctx->firewall, entry.rule.ip, entry.rule.port, NULL);
    } else {
        avl_insert(&ctx->firewall, entry.rule, NULL);
    }
    if (undone_out) {
        *undone_out = entry;
    }
    return 1;
}

int sim_enqueue_packet(SimContext *ctx, Packet pkt) {
    if (!ctx) {
        return 0;
    }
    if (pkt.src_ip_u32 == 0 && pkt.src_ip[0] != '\0') {
        ip_str_to_u32(pkt.src_ip, &pkt.src_ip_u32);
    }
    if (pkt.dst_ip_u32 == 0 && pkt.dst_ip[0] != '\0') {
        ip_str_to_u32(pkt.dst_ip, &pkt.dst_ip_u32);
    }

    if (pkt.priority <= 2) {
        return pheap_push(&ctx->qos_heap, pkt);
    }
    return pqueue_enqueue(&ctx->std_queue, pkt);
}

static void print_path_inline(const int *path, int len) {
    for (int i = 0; i < len; i++) {
        printf("%sR%d", (i > 0) ? " -> " : "", path[i]);
    }
}

void sim_process_single_packet(SimContext *ctx, const Packet *pkt, PacketLog *out_log, int verbose) {
    if (!ctx || !pkt || !out_log) {
        return;
    }

    memset(out_log, 0, sizeof(*out_log));
    out_log->packet = *pkt;
    out_log->dst_router = -1;
    out_log->dijkstra_hops = -1;
    out_log->bfs_hops = -1;

    if (verbose) {
        printf("\n--- Paket #%d Izleme (%s -> %s:%d | %s | Oncelik:%d | %d B | Giris:R%d) ---\n",
               pkt->id, pkt->src_ip, pkt->dst_ip, pkt->dst_port,
               protocol_to_str(pkt->protocol), pkt->priority, pkt->size_bytes, pkt->src_router);
    }

    /* 1. Firewall Kontrolu (AVL Tree) */
    FirewallRule matched_rule;
    if (avl_check_packet(&ctx->firewall, pkt->src_ip_u32, pkt->dst_port, &matched_rule)) {
        if (matched_rule.action == ACTION_DROP) {
            out_log->status = STATUS_DROPPED_FIREWALL;
            safe_strncpy(out_log->note, matched_rule.reason, sizeof(out_log->note));
            if (verbose) {
                printf("  [1/4 Firewall - AVL]  DROP! Sebep: %s\n", matched_rule.reason);
            }
            return;
        }
        if (verbose) {
            printf("  [1/4 Firewall - AVL]  ALLOW (acik kural: %s)\n", matched_rule.reason);
        }
    } else if (verbose) {
        printf("  [1/4 Firewall - AVL]  ALLOW (eslesen engel kurali yok)\n");
    }

    /* 2. Hedef Alt Ag Bulma (Trie - Longest Prefix Match) */
    int dst_router = -1;
    char prefix_buf[MAX_IP_LEN] = "";
    if (!trie_longest_prefix_match(&ctx->routing_table, pkt->dst_ip_u32,
                                   &dst_router, prefix_buf, sizeof(prefix_buf))) {
        out_log->status = STATUS_UNKNOWN_SUBNET;
        safe_strncpy(out_log->note, "Trie yonlendirme tablosunda eslesen alt ag yok", sizeof(out_log->note));
        if (verbose) {
            printf("  [2/4 Trie LPM]        HEDEF BULUNAMADI (%s)\n", pkt->dst_ip);
        }
        return;
    }

    out_log->dst_router = dst_router;
    safe_strncpy(out_log->matched_prefix, prefix_buf, sizeof(out_log->matched_prefix));
    if (verbose) {
        printf("  [2/4 Trie LPM]        Eslesen Prefix: %-18s -> Hedef Router: R%d\n",
               prefix_buf, dst_router);
    }

    /* 3. En Dusuk Gecikme (Dijkstra) ve En Az Hop (BFS) */
    RouteResult dijk_res;
    RouteResult bfs_res;
    int has_dijk = graph_dijkstra(&ctx->graph, pkt->src_router, dst_router, &dijk_res);
    int has_bfs = graph_bfs(&ctx->graph, pkt->src_router, dst_router, &bfs_res);

    if (!has_dijk) {
        out_log->status = STATUS_NO_ROUTE;
        safe_strncpy(out_log->note, "Tum alternatif yollar kapali veya erisilemez", sizeof(out_log->note));
        if (verbose) {
            printf("  [3/4 Graf Rota]       ULAŞILAMAZ! R%d -> R%d aktif yol yok.\n",
                   pkt->src_router, dst_router);
        }
        return;
    }

    out_log->status = STATUS_DELIVERED;
    out_log->dijkstra_latency_ms = dijk_res.total_latency;
    out_log->dijkstra_hops = dijk_res.hop_count;
    out_log->bfs_hops = has_bfs ? bfs_res.hop_count : -1;
    out_log->path_len = dijk_res.path_len;
    for (int i = 0; i < dijk_res.path_len; i++) {
        out_log->path[i] = dijk_res.path[i];
    }
    safe_strncpy(out_log->note, "Teslim edildi", sizeof(out_log->note));

    if (verbose) {
        printf("  [3/4 Dijkstra (ms)]   %.2f ms (%d hop): ", dijk_res.total_latency, dijk_res.hop_count);
        print_path_inline(dijk_res.path, dijk_res.path_len);
        printf("\n");
        if (has_bfs) {
            printf("  [4/4 BFS (min hop)]   %d hop (%.2f ms): ", bfs_res.hop_count, bfs_res.total_latency);
            print_path_inline(bfs_res.path, bfs_res.path_len);
            printf("\n");
        }
    }
}

int sim_run_queued(SimContext *ctx, int verbose) {
    if (!ctx) {
        return 0;
    }

    int processed = 0;
    int delivered = 0;
    int dropped_fw = 0;
    int no_route = 0;
    int unknown_sub = 0;
    double total_latency = 0.0;

    Packet pkt;
    PacketLog log_entry;

    /* Once yuksek oncelikli QoS Min-Heap paketleri islenir */
    while (pheap_pop(&ctx->qos_heap, &pkt)) {
        sim_process_single_packet(ctx, &pkt, &log_entry, verbose);
        append_log(ctx, &log_entry);
        processed++;
        if (log_entry.status == STATUS_DELIVERED) {
            delivered++;
            total_latency += log_entry.dijkstra_latency_ms;
        } else if (log_entry.status == STATUS_DROPPED_FIREWALL) {
            dropped_fw++;
        } else if (log_entry.status == STATUS_NO_ROUTE) {
            no_route++;
        } else {
            unknown_sub++;
        }
    }

    /* Ardindan standart FIFO Queue paketleri islenir */
    while (pqueue_dequeue(&ctx->std_queue, &pkt)) {
        sim_process_single_packet(ctx, &pkt, &log_entry, verbose);
        append_log(ctx, &log_entry);
        processed++;
        if (log_entry.status == STATUS_DELIVERED) {
            delivered++;
            total_latency += log_entry.dijkstra_latency_ms;
        } else if (log_entry.status == STATUS_DROPPED_FIREWALL) {
            dropped_fw++;
        } else if (log_entry.status == STATUS_NO_ROUTE) {
            no_route++;
        } else {
            unknown_sub++;
        }
    }

    if (verbose) {
        printf("\n=== Simulasyon Ozeti ===\n");
        printf("  Islenen Paket   : %d\n", processed);
        printf("  Teslim Edilen   : %d\n", delivered);
        printf("  Firewall Drop   : %d\n", dropped_fw);
        printf("  Bilinmeyen Ag   : %d\n", unknown_sub);
        printf("  Yol Bulunamadi  : %d\n", no_route);
        printf("  Ortalama Gecikme: %.2f ms\n", delivered > 0 ? total_latency / delivered : 0.0);
    }

    return processed;
}

static uint32_t lcg_next(uint32_t *state) {
    *state = (*state * 1664525u + 1013904223u);
    return *state;
}

int sim_measure_benchmark(const SimContext *ctx, int n_packets, BenchResult *out) {
    if (!ctx || n_packets <= 0 || !out) {
        return 0;
    }

    PacketLog *arr_qs = (PacketLog *)calloc((size_t)n_packets, sizeof(PacketLog));
    PacketLog *arr_ms = (PacketLog *)calloc((size_t)n_packets, sizeof(PacketLog));
    uint32_t *test_ips = (uint32_t *)malloc((size_t)n_packets * sizeof(uint32_t));
    if (!arr_qs || !arr_ms || !test_ips) {
        free(arr_qs);
        free(arr_ms);
        free(test_ips);
        return 0;
    }

    uint32_t rng = 42u;
    for (int i = 0; i < n_packets; i++) {
        uint32_t r = lcg_next(&rng);
        arr_qs[i].packet.id = (int)((r % (uint32_t)n_packets) + 1);
        arr_qs[i].packet.size_bytes = (int)(64 + (lcg_next(&rng) % 1436));
        arr_qs[i].dijkstra_latency_ms = (double)(lcg_next(&rng) % 5000) / 10.0;
        arr_qs[i].status = STATUS_DELIVERED;
        arr_ms[i] = arr_qs[i];
        test_ips[i] = (10u << 24) | ((lcg_next(&rng) % 16u) << 16) |
                      ((lcg_next(&rng) % 256u) << 8) | (lcg_next(&rng) % 256u);
    }

    double t0 = get_time_ms();
    int fw_hits = 0;
    for (int i = 0; i < n_packets; i++) {
        if (avl_check_packet(&ctx->firewall, test_ips[i], 80, NULL)) {
            fw_hits++;
        }
    }
    double avl_ms = get_time_ms() - t0;

    t0 = get_time_ms();
    int trie_hits = 0;
    for (int i = 0; i < n_packets; i++) {
        int rid = -1;
        if (trie_longest_prefix_match(&ctx->routing_table, test_ips[i], &rid, NULL, 0)) {
            trie_hits++;
        }
    }
    double trie_ms = get_time_ms() - t0;

    t0 = get_time_ms();
    quicksort_logs(arr_qs, n_packets, SORT_BY_LATENCY);
    double qs_ms = get_time_ms() - t0;

    t0 = get_time_ms();
    mergesort_logs(arr_ms, n_packets, SORT_BY_LATENCY);
    double ms_ms = get_time_ms() - t0;

    quicksort_logs(arr_qs, n_packets, SORT_BY_ID);
    t0 = get_time_ms();
    int bs_hits = 0;
    for (int i = 0; i < n_packets; i++) {
        if (binary_search_by_id(arr_qs, n_packets, (i % n_packets) + 1) >= 0) {
            bs_hits++;
        }
    }
    double bs_ms = get_time_ms() - t0;

    out->n_packets = n_packets;
    out->avl_ms = avl_ms;
    out->trie_ms = trie_ms;
    out->quicksort_ms = qs_ms;
    out->mergesort_ms = ms_ms;
    out->binsearch_ms = bs_ms;
    out->fw_hits = fw_hits;
    out->trie_hits = trie_hits;
    out->bs_hits = bs_hits;

    free(arr_qs);
    free(arr_ms);
    free(test_ips);
    return 1;
}

void sim_run_benchmark(const SimContext *ctx, int n_packets) {
    BenchResult r;
    if (!sim_measure_benchmark(ctx, n_packets, &r)) {
        printf("Bellek yetersiz!\n");
        return;
    }

    printf("\n=== Performans Benchmark (%d Paket) ===\n", r.n_packets);
    printf("  %-32s | %-10s | %s\n", "Islem", "Sure (ms)", "Sonuc");
    printf("  ---------------------------------+------------+----------------\n");
    printf("  %-32s | %10.4f | %d eslesme\n", "AVL Firewall Sorgulama", r.avl_ms, r.fw_hits);
    printf("  %-32s | %10.4f | %d rota bulundu\n", "Trie Longest Prefix Match", r.trie_ms, r.trie_hits);
    printf("  %-32s | %10.4f | Gecikme sirali\n", "QuickSort (Median-of-3)", r.quicksort_ms);
    printf("  %-32s | %10.4f | Gecikme sirali\n", "MergeSort (Stable)", r.mergesort_ms);
    printf("  %-32s | %10.4f | %d ID bulundu\n", "Binary Search (xN)", r.binsearch_ms, r.bs_hits);
}

void sim_print_complexity_table(void) {
    printf("\n=== Zaman / Uzay Karmasikligi ve Uygulama Yontemi Tablosu ===\n");
    printf("  %-22s | %-18s | %-13s | %-10s | %s\n",
           "Veri Yapisi / Alg.", "Operasyon", "Zaman", "Uzay", "Yontem");
    printf("  -----------------------+--------------------+---------------+------------+-------------\n");
    printf("  %-22s | %-18s | %-13s | %-10s | %s\n", "AVL Tree", "insert/delete", "O(log n)", "O(n)", "Rekursif");
    printf("  %-22s | %-18s | %-13s | %-10s | %s\n", "AVL Tree", "search (firewall)", "O(log n)", "O(1) ek", "Iteratif");
    printf("  %-22s | %-18s | %-13s | %-10s | %s\n", "Undo Stack", "push / pop / peek", "O(1) amort.", "O(k)", "Iteratif");
    printf("  %-22s | %-18s | %-13s | %-10s | %s\n", "Binary Trie (IPv4)", "insert / LPM", "O(32)=O(1)", "O(32*R)", "Iteratif");
    printf("  %-22s | %-18s | %-13s | %-10s | %s\n", "FIFO Packet Queue", "enqueue / dequeue", "O(1)", "O(n)", "Iteratif");
    printf("  %-22s | %-18s | %-13s | %-10s | %s\n", "Min-Heap (QoS)", "push / pop", "O(log n)", "O(n)", "Iteratif");
    printf("  %-22s | %-18s | %-13s | %-10s | %s\n", "Graf + Dijkstra", "en dusuk gecikme", "O((V+E)logV)", "O(V+E)", "Iteratif");
    printf("  %-22s | %-18s | %-13s | %-10s | %s\n", "Graf + BFS", "en az hop rota", "O(V+E)", "O(V+E)", "Iteratif");
    printf("  %-22s | %-18s | %-13s | %-10s | %s\n", "QuickSort", "log siralama", "O(n log n)*", "O(log n)", "Rekursif");
    printf("  %-22s | %-18s | %-13s | %-10s | %s\n", "MergeSort", "log siralama", "O(n log n)", "O(n)", "Rekursif");
    printf("  %-22s | %-18s | %-13s | %-10s | %s\n", "Binary Search", "ID / min latency", "O(log n)", "O(1)", "Iteratif");
    printf("  * QuickSort en kotu durumda O(n^2) olmakla birlikte median-of-three pivot ile optimize edilmistir.\n");
}
