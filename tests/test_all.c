#include "avl.h"
#include "csv_io.h"
#include "graph.h"
#include "heap.h"
#include "queue.h"
#include "simulator.h"
#include "sort_search.h"
#include "stack.h"
#include "trie.h"
#include <assert.h>
#include <math.h>

static void test_ip_parser(void) {
    uint32_t ip = 0;
    assert(ip_str_to_u32("192.168.1.1", &ip) == 1);
    assert(ip == 0xC0A80101u);

    char buf[MAX_IP_LEN];
    ip_u32_to_str(ip, buf, sizeof(buf));
    assert(strcmp(buf, "192.168.1.1") == 0);

    assert(ip_str_to_u32("0.0.0.0", &ip) == 1 && ip == 0u);
    assert(ip_str_to_u32("255.255.255.255", &ip) == 1 && ip == 0xFFFFFFFFu);

    assert(ip_str_to_u32("256.1.1.1", &ip) == 0);
    assert(ip_str_to_u32("192.168.1", &ip) == 0);
    assert(ip_str_to_u32("192.168.01.1", &ip) == 0);
    assert(ip_str_to_u32("abc.def.0.1", &ip) == 0);
    assert(ip_str_to_u32("1.2.3.4.5", &ip) == 0);
    printf("[PASS] test_ip_parser\n");
}

static void test_avl_tree(void) {
    AVLTree tree;
    avl_init(&tree);

    /* 200 kurali sirali ve ters karisik ekle + denge kontrolu */
    for (int i = 1; i <= 100; i++) {
        FirewallRule r = {0};
        r.ip = (10u << 24) | (uint32_t)i;
        ip_u32_to_str(r.ip, r.ip_str, sizeof(r.ip_str));
        r.port = 1000 + i;
        r.action = ACTION_DROP;
        snprintf(r.reason, sizeof(r.reason), "Rule %d", i);
        assert(avl_insert(&tree, r, NULL) == 1);
        assert(avl_verify_balance(&tree) == 1);
    }
    for (int i = 200; i >= 101; i--) {
        FirewallRule r = {0};
        r.ip = (10u << 24) | (uint32_t)i;
        ip_u32_to_str(r.ip, r.ip_str, sizeof(r.ip_str));
        r.port = 1000 + i;
        r.action = ACTION_DROP;
        snprintf(r.reason, sizeof(r.reason), "Rule %d", i);
        assert(avl_insert(&tree, r, NULL) == 1);
        assert(avl_verify_balance(&tree) == 1);
    }
    assert(tree.size == 200);
    assert(avl_get_height(&tree) <= 9);

    /* Silme testleri (yaprak, tek cocuk, cift cocuk) */
    for (int i = 1; i <= 200; i += 2) {
        uint32_t ip = (10u << 24) | (uint32_t)i;
        FirewallRule del_out;
        assert(avl_delete(&tree, ip, 1000 + i, &del_out) == 1);
        assert(avl_verify_balance(&tree) == 1);
    }
    assert(tree.size == 100);

    /* 3 kademeli firewall eslesme testi */
    FirewallRule r_port = {0};
    r_port.ip = 0;
    safe_strncpy(r_port.ip_str, "0.0.0.0", sizeof(r_port.ip_str));
    r_port.port = 23;
    r_port.action = ACTION_DROP;
    safe_strncpy(r_port.reason, "Block Telnet", sizeof(r_port.reason));
    assert(avl_insert(&tree, r_port, NULL) == 1);

    uint32_t some_ip = 0;
    assert(ip_str_to_u32("192.168.50.5", &some_ip) == 1);
    FirewallRule matched;
    assert(avl_check_packet(&tree, some_ip, 23, &matched) == 1);
    assert(strcmp(matched.reason, "Block Telnet") == 0);
    assert(avl_check_packet(&tree, some_ip, 443, &matched) == 0);

    avl_free(&tree);
    printf("[PASS] test_avl_tree\n");
}

static void test_stack_undo(void) {
    SimContext ctx;
    sim_init(&ctx);

    uint32_t ip = 0;
    ip_str_to_u32("10.20.30.40", &ip);

    FirewallRule r = {0};
    r.ip = ip;
    safe_strncpy(r.ip_str, "10.20.30.40", sizeof(r.ip_str));
    r.port = 8080;
    r.action = ACTION_DROP;
    safe_strncpy(r.reason, "Temp block", sizeof(r.reason));

    assert(sim_add_firewall_rule(&ctx, r) == 1);
    assert(avl_search(&ctx.firewall, ip, 8080) != NULL);

    UndoEntry undone;
    assert(sim_undo_firewall(&ctx, &undone) == 1);
    assert(avl_search(&ctx.firewall, ip, 8080) == NULL);

    /* Tekrar ekle -> sil -> undo ile geri gelsin */
    assert(sim_add_firewall_rule(&ctx, r) == 1);
    assert(sim_remove_firewall_rule(&ctx, ip, 8080) == 1);
    assert(avl_search(&ctx.firewall, ip, 8080) == NULL);
    assert(sim_undo_firewall(&ctx, &undone) == 1);
    assert(avl_search(&ctx.firewall, ip, 8080) != NULL);

    /* Bos stack guvenligi */
    UndoStack empty_s;
    stack_init(&empty_s);
    assert(stack_pop(&empty_s, &undone) == 0);
    assert(stack_is_empty(&empty_s) == 1);
    stack_free(&empty_s);

    sim_free(&ctx);
    printf("[PASS] test_stack_undo\n");
}

static void test_trie_lpm(void) {
    Trie t;
    trie_init(&t);

    assert(trie_insert(&t, "10.0.0.0/8", 1) == 1);
    assert(trie_insert(&t, "10.0.0.0/16", 4) == 1);
    assert(trie_insert(&t, "10.0.5.0/24", 8) == 1);
    assert(t.count == 3);

    uint32_t ip = 0;
    int rid = -1;
    char prefix[MAX_IP_LEN] = "";

    ip_str_to_u32("10.0.5.42", &ip);
    assert(trie_longest_prefix_match(&t, ip, &rid, prefix, sizeof(prefix)) == 1);
    assert(rid == 8);
    assert(strcmp(prefix, "10.0.5.0/24") == 0);

    ip_str_to_u32("10.0.9.1", &ip);
    assert(trie_longest_prefix_match(&t, ip, &rid, prefix, sizeof(prefix)) == 1);
    assert(rid == 4);

    /* /24 silinince /16'ya dusmeli */
    assert(trie_delete(&t, "10.0.5.0/24") == 1);
    ip_str_to_u32("10.0.5.42", &ip);
    assert(trie_longest_prefix_match(&t, ip, &rid, prefix, sizeof(prefix)) == 1);
    assert(rid == 4);

    /* Eslesmeyen IP */
    ip_str_to_u32("8.8.8.8", &ip);
    assert(trie_longest_prefix_match(&t, ip, &rid, prefix, sizeof(prefix)) == 0);

    trie_free(&t);
    printf("[PASS] test_trie_lpm\n");
}

static void test_queue_and_heap(void) {
    PacketQueue q;
    pqueue_init(&q);
    for (int i = 1; i <= 5; i++) {
        Packet p = {0};
        p.id = i;
        assert(pqueue_enqueue(&q, p) == 1);
    }
    for (int i = 1; i <= 5; i++) {
        Packet out;
        assert(pqueue_dequeue(&q, &out) == 1);
        assert(out.id == i);
    }
    assert(pqueue_dequeue(&q, NULL) == 0);
    pqueue_free(&q);

    PacketHeap h;
    pheap_init(&h);
    Packet p1 = {.id = 10, .priority = 2};
    Packet p2 = {.id = 5, .priority = 1};
    Packet p3 = {.id = 2, .priority = 1};
    Packet p4 = {.id = 20, .priority = 3};
    assert(pheap_push(&h, p1) == 1);
    assert(pheap_push(&h, p2) == 1);
    assert(pheap_push(&h, p3) == 1);
    assert(pheap_push(&h, p4) == 1);

    Packet pop_out;
    assert(pheap_pop(&h, &pop_out) == 1 && pop_out.id == 2);
    assert(pheap_pop(&h, &pop_out) == 1 && pop_out.id == 5);
    assert(pheap_pop(&h, &pop_out) == 1 && pop_out.id == 10);
    assert(pheap_pop(&h, &pop_out) == 1 && pop_out.id == 20);
    assert(pheap_pop(&h, &pop_out) == 0);
    pheap_free(&h);
    printf("[PASS] test_queue_and_heap\n");
}

static void test_graph_dijkstra_bfs(void) {
    Graph g;
    graph_init(&g);
    for (int i = 0; i < 4; i++) {
        char name[16];
        snprintf(name, sizeof(name), "R%d", i);
        assert(graph_add_router(&g, i, name, "Test") == 1);
    }

    /* 0->3 direkt 50ms (1 hop), 0->1->2->3 toplam 6ms (3 hop) */
    assert(graph_add_link(&g, 0, 3, 50.0, 1000, 1) == 1);
    assert(graph_add_link(&g, 0, 1, 2.0, 10000, 1) == 1);
    assert(graph_add_link(&g, 1, 2, 2.0, 10000, 1) == 1);
    assert(graph_add_link(&g, 2, 3, 2.0, 10000, 1) == 1);

    RouteResult dijk, bfs;
    assert(graph_dijkstra(&g, 0, 3, &dijk) == 1);
    assert(dijk.hop_count == 3);
    assert(fabs(dijk.total_latency - 6.0) < 1e-6);

    assert(graph_bfs(&g, 0, 3, &bfs) == 1);
    assert(bfs.hop_count == 1);

    /* 1-2 baglantisini kopar -> Dijkstra artik 0->3 (50ms) secmeli */
    assert(graph_set_link_status(&g, 1, 2, 0) == 1);
    assert(graph_dijkstra(&g, 0, 3, &dijk) == 1);
    assert(dijk.hop_count == 1);
    assert(fabs(dijk.total_latency - 50.0) < 1e-6);

    /* 0-3 de kopunca yol kalmamali */
    assert(graph_set_link_status(&g, 0, 3, 0) == 1);
    assert(graph_dijkstra(&g, 0, 3, &dijk) == 0);
    assert(dijk.found == 0);

    graph_free(&g);
    printf("[PASS] test_graph_dijkstra_bfs\n");
}

static void test_sort_and_binary_search(void) {
    enum { N = 500 };
    PacketLog *a = (PacketLog *)calloc(N, sizeof(PacketLog));
    PacketLog *b = (PacketLog *)calloc(N, sizeof(PacketLog));
    assert(a != NULL && b != NULL);

    uint32_t rng = 12345u;
    for (int i = 0; i < N; i++) {
        rng = rng * 1664525u + 1013904223u;
        a[i].packet.id = N - i;
        a[i].packet.size_bytes = (int)(64 + (rng % 1400));
        a[i].dijkstra_latency_ms = (double)(rng % 1000) / 10.0;
        b[i] = a[i];
    }

    quicksort_logs(a, N, SORT_BY_LATENCY);
    mergesort_logs(b, N, SORT_BY_LATENCY);

    for (int i = 0; i < N; i++) {
        assert(a[i].packet.id == b[i].packet.id);
        if (i > 0) {
            assert(a[i - 1].dijkstra_latency_ms <= a[i].dijkstra_latency_ms);
        }
    }

    int idx = binary_search_min_latency(a, N, 50.0);
    assert(idx >= 0 && a[idx].dijkstra_latency_ms >= 50.0);
    if (idx > 0) {
        assert(a[idx - 1].dijkstra_latency_ms < 50.0);
    }

    quicksort_logs(a, N, SORT_BY_ID);
    assert(binary_search_by_id(a, N, 1) == 0);
    assert(binary_search_by_id(a, N, 250) == 249);
    assert(binary_search_by_id(a, N, 9999) == -1);

    free(a);
    free(b);
    printf("[PASS] test_sort_and_binary_search\n");
}

static void test_csv_integration(void) {
    SimContext ctx;
    sim_init(&ctx);
    assert(sim_load_all(&ctx, "data") == 1);
    assert(ctx.graph.num_routers == 10);
    assert(ctx.graph.num_edges == 16);
    assert(ctx.routing_table.count == 12);
    assert(ctx.firewall.size == 8);
    assert(avl_verify_balance(&ctx.firewall) == 1);

    Packet *pkts = NULL;
    int count = 0;
    assert(csv_load_packets("data/packets.csv", &pkts, &count) == 30);
    for (int i = 0; i < count; i++) {
        assert(sim_enqueue_packet(&ctx, pkts[i]) == 1);
    }
    free(pkts);

    int processed = sim_run_queued(&ctx, 0);
    assert(processed == 30);
    assert(ctx.log_count == 30);

    int delivered = 0, fw_drop = 0, unknown = 0;
    for (int i = 0; i < ctx.log_count; i++) {
        if (ctx.logs[i].status == STATUS_DELIVERED) delivered++;
        else if (ctx.logs[i].status == STATUS_DROPPED_FIREWALL) fw_drop++;
        else if (ctx.logs[i].status == STATUS_UNKNOWN_SUBNET) unknown++;
    }
    assert(delivered > 0);
    assert(fw_drop >= 5);
    assert(unknown == 2); /* 8.8.8.8 ve 1.1.1.1 */

    assert(csv_export_logs("data/test_export.csv", ctx.logs, ctx.log_count) == 1);
    remove("data/test_export.csv");

    sim_free(&ctx);
    printf("[PASS] test_csv_integration\n");
}

int main(void) {
    test_ip_parser();
    test_avl_tree();
    test_stack_undo();
    test_trie_lpm();
    test_queue_and_heap();
    test_graph_dijkstra_bfs();
    test_sort_and_binary_search();
    test_csv_integration();
    printf("\nTum testler basariyla gecti (8/8)!\n");
    return 0;
}
