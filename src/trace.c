#include "trace.h"
#include "csv_io.h"

#include <inttypes.h>
#include <time.h>

#define TRACE_MAX_AVL_PATH 64
#define TRACE_BENCH_PACKETS 10000

/* Baglanti kopmasi senaryosu: R6-R7 hatti kesilir, 1 numarali paket yeniden yonlendirilir. */
#define TRACE_CUT_U 6
#define TRACE_CUT_V 7
#define TRACE_REROUTE_PACKET_ID 1

/* ------------------------------------------------------------------ */
/* JSON yardimcilari                                                   */
/* ------------------------------------------------------------------ */

static void json_str(FILE *f, const char *s) {
    fputc('"', f);
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            fputc('\\', f);
            fputc((int)c, f);
        } else if (c < 0x20) {
            fprintf(f, "\\u%04x", c);
        } else {
            fputc((int)c, f);
        }
    }
    fputc('"', f);
}

static void json_int_array(FILE *f, const int *a, int n) {
    fputc('[', f);
    for (int i = 0; i < n; i++) {
        fprintf(f, "%s%d", (i > 0) ? "," : "", a[i]);
    }
    fputc(']', f);
}

/* ------------------------------------------------------------------ */
/* Graf                                                                */
/* ------------------------------------------------------------------ */

static void write_topology(FILE *f, const Graph *g) {
    fputs("\"routers\":[", f);
    for (int i = 0; i < g->num_routers; i++) {
        const Router *r = &g->routers[i];
        fprintf(f, "%s{\"id\":%d,\"name\":", (i > 0) ? "," : "", r->id);
        json_str(f, r->name);
        fputs(",\"region\":", f);
        json_str(f, r->region);
        fputc('}', f);
    }
    fputs("],\n\"links\":[", f);

    /* Yonsuz graf: her kenar iki listede de var, sadece u < v olani yaziyoruz. */
    int first = 1;
    for (int u = 0; u < g->num_routers; u++) {
        for (const Edge *e = g->routers[u].head; e != NULL; e = e->next) {
            if (u < e->dest) {
                fprintf(f, "%s{\"u\":%d,\"v\":%d,\"lat\":%.2f,\"bw\":%d,\"active\":%d}",
                        first ? "" : ",", u, e->dest, e->latency_ms, e->bandwidth_mbps, e->active);
                first = 0;
            }
        }
    }
    fputs("]", f);
}

static int edge_status(const Graph *g, int u, int v) {
    if (u < 0 || u >= g->num_routers) {
        return -1;
    }
    for (const Edge *e = g->routers[u].head; e != NULL; e = e->next) {
        if (e->dest == v) {
            return e->active;
        }
    }
    return -1;
}

static void write_route(FILE *f, const char *name, int found, const RouteResult *r) {
    fprintf(f, "\"%s\":{\"found\":%d,\"path\":", name, found);
    json_int_array(f, r->path, found ? r->path_len : 0);
    fprintf(f, ",\"lat\":%.2f,\"hops\":%d,\"visit\":", found ? r->total_latency : 0.0,
            found ? r->hop_count : -1);
    json_int_array(f, r->visit_order, r->visit_count);
    fputc('}', f);
}

/* ------------------------------------------------------------------ */
/* AVL                                                                 */
/* ------------------------------------------------------------------ */

static void write_avl_node(FILE *f, const AVLNode *n) {
    if (!n) {
        fputs("null", f);
        return;
    }
    fprintf(f, "{\"k\":%" PRIu64 ",\"ip\":", n->key);
    json_str(f, (n->rule.ip == 0) ? "*" : n->rule.ip_str);
    fprintf(f, ",\"port\":%d,\"act\":\"%s\",\"why\":", n->rule.port, action_to_str(n->rule.action));
    json_str(f, n->rule.reason);
    fprintf(f, ",\"h\":%d,\"l\":", n->height);
    write_avl_node(f, n->left);
    fputs(",\"r\":", f);
    write_avl_node(f, n->right);
    fputc('}', f);
}

/* avl_search ile ayni yolu izler, ziyaret edilen dugum anahtarlarini kaydeder. */
static int avl_walk(const AVLTree *t, uint32_t ip, int port, uint64_t *path, int *len) {
    uint64_t key = firewall_make_key(ip, port);
    const AVLNode *curr = t->root;
    *len = 0;
    while (curr) {
        if (*len < TRACE_MAX_AVL_PATH) {
            path[(*len)++] = curr->key;
        }
        if (key < curr->key) {
            curr = curr->left;
        } else if (key > curr->key) {
            curr = curr->right;
        } else {
            return 1;
        }
    }
    return 0;
}

static void write_avl_check(FILE *f, const AVLTree *t, const char *label, uint32_t ip,
                            const char *ip_disp, int port, int *found_out) {
    uint64_t path[TRACE_MAX_AVL_PATH];
    int len = 0;
    int found = avl_walk(t, ip, port, path, &len);
    fputs("{\"label\":", f);
    json_str(f, label);
    fputs(",\"ip\":", f);
    json_str(f, ip_disp);
    fprintf(f, ",\"port\":%d,\"key\":%" PRIu64 ",\"found\":%d,\"path\":[", port,
            firewall_make_key(ip, port), found);
    for (int i = 0; i < len; i++) {
        fprintf(f, "%s%" PRIu64, (i > 0) ? "," : "", path[i]);
    }
    fputs("]}", f);
    *found_out = found;
}

/* avl_check_packet ile ayni 3 kademeli sirayi izler (eslesme bulununca durur). */
static void write_firewall_stage(FILE *f, const AVLTree *t, const Packet *pkt) {
    int found = 0;
    fputs("\"fw\":{\"checks\":[", f);
    write_avl_check(f, t, "IP + Port", pkt->src_ip_u32, pkt->src_ip, pkt->dst_port, &found);
    if (!found) {
        fputc(',', f);
        write_avl_check(f, t, "IP + tum portlar", pkt->src_ip_u32, pkt->src_ip, -1, &found);
    }
    if (!found) {
        fputc(',', f);
        write_avl_check(f, t, "Tum IP'ler + Port", 0, "*", pkt->dst_port, &found);
    }
    fputs("],\"rule\":", f);

    FirewallRule rule;
    if (avl_check_packet(t, pkt->src_ip_u32, pkt->dst_port, &rule)) {
        fputs("{\"ip\":", f);
        json_str(f, (rule.ip == 0) ? "*" : rule.ip_str);
        fprintf(f, ",\"port\":%d,\"act\":\"%s\",\"why\":", rule.port, action_to_str(rule.action));
        json_str(f, rule.reason);
        fputc('}', f);
    } else {
        fputs("null", f);
    }
    fputc('}', f);
}

/* ------------------------------------------------------------------ */
/* Trie                                                                */
/* ------------------------------------------------------------------ */

static void write_trie_routes(FILE *f, const TrieNode *n, int *first) {
    if (!n) {
        return;
    }
    if (n->is_route) {
        fprintf(f, "%s{\"cidr\":", *first ? "" : ",");
        json_str(f, n->cidr);
        fprintf(f, ",\"len\":%d,\"router\":%d}", n->prefix_len, n->router_id);
        *first = 0;
    }
    write_trie_routes(f, n->children[0], first);
    write_trie_routes(f, n->children[1], first);
}

/* trie_longest_prefix_match ile ayni bit yolunu izler; yol ustundeki rota dugumlerini kaydeder. */
static void write_trie_stage(FILE *f, const Trie *t, uint32_t ip) {
    char bits[33];
    for (int i = 0; i < 32; i++) {
        bits[i] = ((ip >> (31 - i)) & 1u) ? '1' : '0';
    }
    bits[32] = '\0';

    fprintf(f, "\"trie\":{\"bits\":\"%s\",", bits);
    int depth = 0;
    int first = 1;
    fputs("\"cand\":[", f);
    const TrieNode *curr = t->root;
    if (curr && curr->is_route) {
        fputs("{\"cidr\":", f);
        json_str(f, curr->cidr);
        fprintf(f, ",\"len\":%d,\"router\":%d}", curr->prefix_len, curr->router_id);
        first = 0;
    }
    for (int i = 0; i < 32 && curr; i++) {
        int bit = (int)((ip >> (31 - i)) & 1u);
        curr = curr->children[bit];
        if (!curr) {
            break;
        }
        depth = i + 1;
        if (curr->is_route) {
            fprintf(f, "%s{\"cidr\":", first ? "" : ",");
            json_str(f, curr->cidr);
            fprintf(f, ",\"len\":%d,\"router\":%d}", curr->prefix_len, curr->router_id);
            first = 0;
        }
    }
    fprintf(f, "],\"depth\":%d}", depth);
}

/* ------------------------------------------------------------------ */
/* Heap / Queue anlik goruntuleri                                      */
/* ------------------------------------------------------------------ */

static void write_heap(FILE *f, const PacketHeap *h) {
    fputs("\"heap\":[", f);
    for (int i = 0; i < h->size; i++) {
        fprintf(f, "%s{\"id\":%d,\"p\":%d}", (i > 0) ? "," : "", h->data[i].id, h->data[i].priority);
    }
    fputc(']', f);
}

static void write_fifo(FILE *f, const PacketQueue *q) {
    fputs("\"fifo\":[", f);
    int i = 0;
    for (const PacketQueueNode *n = q->front; n != NULL; n = n->next, i++) {
        fprintf(f, "%s{\"id\":%d,\"p\":%d}", (i > 0) ? "," : "", n->pkt.id, n->pkt.priority);
    }
    fputc(']', f);
}

static void write_packet_header(FILE *f, const Packet *p) {
    fprintf(f, "\"id\":%d,\"src\":", p->id);
    json_str(f, p->src_ip);
    fputs(",\"dst\":", f);
    json_str(f, p->dst_ip);
    fprintf(f, ",\"port\":%d,\"proto\":\"%s\",\"prio\":%d,\"size\":%d,\"from\":%d",
            p->dst_port, protocol_to_str(p->protocol), p->priority, p->size_bytes, p->src_router);
}

/* ------------------------------------------------------------------ */
/* Paket isleme kaydi                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    int delivered;
    int dropped_fw;
    int unknown_subnet;
    int no_route;
    double total_latency;
} TraceSummary;

static void write_processed_packet(FILE *f, SimContext *ctx, const Packet *pkt, const char *queue_name,
                                   TraceSummary *sum) {
    PacketLog log_entry;
    sim_process_single_packet(ctx, pkt, &log_entry, 0);

    fputs("{", f);
    write_packet_header(f, pkt);
    fprintf(f, ",\"queue\":\"%s\",", queue_name);
    write_heap(f, &ctx->qos_heap);
    fputc(',', f);
    write_fifo(f, &ctx->std_queue);
    fputs(",\n  ", f);

    write_firewall_stage(f, &ctx->firewall, pkt);

    if (log_entry.status != STATUS_DROPPED_FIREWALL) {
        fputs(",\n  ", f);
        write_trie_stage(f, &ctx->routing_table, pkt->dst_ip_u32);
    }

    if (log_entry.dst_router >= 0) {
        RouteResult dr;
        RouteResult br;
        int has_d = graph_dijkstra(&ctx->graph, pkt->src_router, log_entry.dst_router, &dr);
        int has_b = graph_bfs(&ctx->graph, pkt->src_router, log_entry.dst_router, &br);
        fprintf(f, ",\n  \"to\":%d,\"prefix\":", log_entry.dst_router);
        json_str(f, log_entry.matched_prefix);
        fputs(",", f);
        write_route(f, "dijkstra", has_d, &dr);
        fputc(',', f);
        write_route(f, "bfs", has_b, &br);
    }

    fprintf(f, ",\n  \"status\":\"%s\",\"note\":", status_to_str(log_entry.status));
    json_str(f, log_entry.note);
    fputs("}", f);

    switch (log_entry.status) {
        case STATUS_DELIVERED:
            sum->delivered++;
            sum->total_latency += log_entry.dijkstra_latency_ms;
            break;
        case STATUS_DROPPED_FIREWALL:
            sum->dropped_fw++;
            break;
        case STATUS_UNKNOWN_SUBNET:
            sum->unknown_subnet++;
            break;
        default:
            sum->no_route++;
            break;
    }
}

/* ------------------------------------------------------------------ */
/* Senaryolar                                                          */
/* ------------------------------------------------------------------ */

static void write_reroute_scenario(FILE *f, SimContext *ctx, const Packet *packets, int count) {
    const Packet *chosen = NULL;
    for (int i = 0; i < count; i++) {
        if (packets[i].id == TRACE_REROUTE_PACKET_ID) {
            chosen = &packets[i];
            break;
        }
    }
    int original = edge_status(&ctx->graph, TRACE_CUT_U, TRACE_CUT_V);
    if (!chosen || original < 0) {
        fputs("null", f);
        return;
    }

    Packet pkt = *chosen;
    if (pkt.dst_ip_u32 == 0) {
        ip_str_to_u32(pkt.dst_ip, &pkt.dst_ip_u32);
    }
    int dst = -1;
    char prefix[MAX_IP_LEN] = "";
    if (!trie_longest_prefix_match(&ctx->routing_table, pkt.dst_ip_u32, &dst, prefix, sizeof(prefix))) {
        fputs("null", f);
        return;
    }

    RouteResult d1, b1, d2, b2;
    graph_set_link_status(&ctx->graph, TRACE_CUT_U, TRACE_CUT_V, 1);
    int hd1 = graph_dijkstra(&ctx->graph, pkt.src_router, dst, &d1);
    int hb1 = graph_bfs(&ctx->graph, pkt.src_router, dst, &b1);

    graph_set_link_status(&ctx->graph, TRACE_CUT_U, TRACE_CUT_V, 0);
    int hd2 = graph_dijkstra(&ctx->graph, pkt.src_router, dst, &d2);
    int hb2 = graph_bfs(&ctx->graph, pkt.src_router, dst, &b2);

    /* Grafi senaryodan onceki haline geri getir. */
    graph_set_link_status(&ctx->graph, TRACE_CUT_U, TRACE_CUT_V, original);

    fprintf(f, "{\"cut\":[%d,%d],\"packet\":{", TRACE_CUT_U, TRACE_CUT_V);
    write_packet_header(f, &pkt);
    fprintf(f, "},\"to\":%d,\"prefix\":", dst);
    json_str(f, prefix);
    fputs(",\n \"before\":{", f);
    write_route(f, "dijkstra", hd1, &d1);
    fputc(',', f);
    write_route(f, "bfs", hb1, &b1);
    fputs("},\n \"after\":{", f);
    write_route(f, "dijkstra", hd2, &d2);
    fputc(',', f);
    write_route(f, "bfs", hb2, &b2);
    fputs("}}", f);
}

static void write_undo_scenario(FILE *f, SimContext *ctx) {
    FirewallRule rule;
    memset(&rule, 0, sizeof(rule));
    safe_strncpy(rule.ip_str, "192.168.1.55", sizeof(rule.ip_str));
    ip_str_to_u32(rule.ip_str, &rule.ip);
    rule.port = 80;
    rule.action = ACTION_DROP;
    safe_strncpy(rule.reason, "Demo engeli", sizeof(rule.reason));

    fputs("{\"rule\":{\"ip\":", f);
    json_str(f, rule.ip_str);
    fprintf(f, ",\"port\":%d,\"act\":\"%s\",\"why\":", rule.port, action_to_str(rule.action));
    json_str(f, rule.reason);
    fprintf(f, ",\"key\":%" PRIu64 "},\n \"before\":{\"stack\":%d,\"height\":%d,\"tree\":",
            firewall_make_key(rule.ip, rule.port), stack_size(&ctx->undo_stack),
            avl_get_height(&ctx->firewall));
    write_avl_node(f, ctx->firewall.root);

    /* Ekleme oncesi: yeni anahtarin agacta arandigi yol (yaprakta biter). */
    uint64_t path[TRACE_MAX_AVL_PATH];
    int len = 0;
    int exists = avl_walk(&ctx->firewall, rule.ip, rule.port, path, &len);
    fprintf(f, ",\"exists\":%d,\"path\":[", exists);
    for (int i = 0; i < len; i++) {
        fprintf(f, "%s%" PRIu64, (i > 0) ? "," : "", path[i]);
    }
    fputc(']', f);

    int added = sim_add_firewall_rule(ctx, rule);
    UndoEntry top;
    int has_top = stack_peek(&ctx->undo_stack, &top);
    fprintf(f, "},\n \"afterAdd\":{\"ok\":%d,\"stack\":%d,\"top\":\"%s\",\"height\":%d,\"tree\":", added,
            stack_size(&ctx->undo_stack),
            has_top ? (top.type == UNDO_ADD ? "UNDO_ADD" : "UNDO_DELETE") : "",
            avl_get_height(&ctx->firewall));
    write_avl_node(f, ctx->firewall.root);

    UndoEntry undone;
    int undid = added ? sim_undo_firewall(ctx, &undone) : 0;
    fprintf(f, "},\n \"afterUndo\":{\"ok\":%d,\"stack\":%d,\"height\":%d,\"tree\":", undid,
            stack_size(&ctx->undo_stack), avl_get_height(&ctx->firewall));
    write_avl_node(f, ctx->firewall.root);
    fputs("}}", f);
}

/* ------------------------------------------------------------------ */
/* Ana fonksiyon                                                       */
/* ------------------------------------------------------------------ */

int trace_export(SimContext *ctx, const char *packets_csv, const char *out_path) {
    if (!ctx || !packets_csv || !out_path) {
        return 0;
    }

    Packet *packets = NULL;
    int count = 0;
    if (csv_load_packets(packets_csv, &packets, &count) < 0) {
        return 0;
    }

    FILE *f = fopen(out_path, "w");
    if (!f) {
        free(packets);
        return 0;
    }

    char stamp[32] = "";
    time_t now = time(NULL);
    struct tm *lt = localtime(&now);
    if (lt) {
        strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M", lt);
    }

    fputs("/* packet_sim.exe --trace tarafindan uretildi. Elle duzenlemeyin. */\n", f);
    fputs("window.TRACE = {\n\"generated\":", f);
    json_str(f, stamp);
    fputs(",\n", f);
    write_topology(f, &ctx->graph);

    fputs(",\n\"routes\":[", f);
    int first = 1;
    write_trie_routes(f, ctx->routing_table.root, &first);
    fprintf(f, "],\n\"firewallSize\":%d,\"firewallHeight\":%d,\n\"firewall\":", ctx->firewall.size,
            avl_get_height(&ctx->firewall));
    write_avl_node(f, ctx->firewall.root);

    /* 1) Kuyruklara alma: CSV sirasiyla, her adimdan sonra heap dizisi ve FIFO durumu. */
    fputs(",\n\"enqueue\":[\n", f);
    for (int i = 0; i < count; i++) {
        int heap_before = pheap_size(&ctx->qos_heap);
        sim_enqueue_packet(ctx, packets[i]);
        int to_heap = pheap_size(&ctx->qos_heap) > heap_before;
        fprintf(f, "%s {\"id\":%d,\"prio\":%d,\"to\":\"%s\",", (i > 0) ? ",\n" : "", packets[i].id,
                packets[i].priority, to_heap ? "heap" : "fifo");
        write_heap(f, &ctx->qos_heap);
        fputc(',', f);
        write_fifo(f, &ctx->std_queue);
        fputc('}', f);
    }

    /* 2) Isleme: once Min-Heap (acil), sonra FIFO (normal) — sim_run_queued ile ayni sira. */
    fputs("\n],\n\"packets\":[\n", f);
    TraceSummary sum = {0, 0, 0, 0, 0.0};
    Packet pkt;
    int n_written = 0;
    while (pheap_pop(&ctx->qos_heap, &pkt)) {
        if (n_written++ > 0) {
            fputs(",\n", f);
        }
        write_processed_packet(f, ctx, &pkt, "heap", &sum);
    }
    while (pqueue_dequeue(&ctx->std_queue, &pkt)) {
        if (n_written++ > 0) {
            fputs(",\n", f);
        }
        write_processed_packet(f, ctx, &pkt, "fifo", &sum);
    }
    fprintf(f,
            "\n],\n\"summary\":{\"total\":%d,\"delivered\":%d,\"dropped\":%d,\"unknown\":%d,"
            "\"noRoute\":%d,\"avgLatency\":%.2f},\n",
            n_written, sum.delivered, sum.dropped_fw, sum.unknown_subnet, sum.no_route,
            sum.delivered > 0 ? sum.total_latency / sum.delivered : 0.0);

    /* 3) Baglanti kopmasi senaryosu */
    fputs("\"reroute\":", f);
    write_reroute_scenario(f, ctx, packets, count);

    /* 4) Firewall kural ekleme + Undo (Stack) senaryosu */
    fputs(",\n\"undo\":", f);
    write_undo_scenario(f, ctx);

    /* 5) Performans olcumu */
    BenchResult b;
    if (sim_measure_benchmark(ctx, TRACE_BENCH_PACKETS, &b)) {
        fprintf(f,
                ",\n\"bench\":{\"n\":%d,\"avl\":%.4f,\"trie\":%.4f,\"quicksort\":%.4f,"
                "\"mergesort\":%.4f,\"binsearch\":%.4f}",
                b.n_packets, b.avl_ms, b.trie_ms, b.quicksort_ms, b.mergesort_ms, b.binsearch_ms);
    } else {
        fputs(",\n\"bench\":null", f);
    }

    fputs("\n};\n", f);
    int ok = (ferror(f) == 0);
    if (fclose(f) != 0) {
        ok = 0;
    }
    free(packets);
    return ok;
}
