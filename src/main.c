#include "csv_io.h"
#include "simulator.h"
#include "sort_search.h"
#include "trace.h"

static void read_line(const char *prompt, char *buf, size_t size) {
    if (prompt) {
        printf("%s", prompt);
    }
    if (!fgets(buf, (int)size, stdin)) {
        buf[0] = '\0';
        return;
    }
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = '\0';
    }
}

static int read_int(const char *prompt, int fallback) {
    char buf[64];
    read_line(prompt, buf, sizeof(buf));
    if (buf[0] == '\0') {
        return fallback;
    }
    char *endptr = NULL;
    long v = strtol(buf, &endptr, 10);
    if (endptr == buf) {
        return fallback;
    }
    return (int)v;
}

static void handle_firewall_menu(SimContext *ctx) {
    while (1) {
        printf("\n--- Firewall Yonetimi (AVL Tree + Stack Undo) ---\n");
        printf("  Aktif Kural: %d | Agac Yuksekligi: %d | Undo Yigini: %d\n",
               ctx->firewall.size, avl_get_height(&ctx->firewall), stack_size(&ctx->undo_stack));
        printf("  1. Kurallari Listele (Inorder)\n");
        printf("  2. Yeni Kural Ekle\n");
        printf("  3. Kural Sil\n");
        printf("  4. Son Islemi Geri Al (Undo)\n");
        printf("  0. Ana Menuye Don\n");

        int ch = read_int("Secim: ", -1);
        if (ch == 0) {
            break;
        } else if (ch == 1) {
            avl_inorder_print(&ctx->firewall);
        } else if (ch == 2) {
            char ip_buf[MAX_IP_LEN];
            char act_buf[16];
            char reason_buf[MAX_REASON_LEN];
            read_line("Kaynak IP (* veya 0.0.0.0 tum IP'ler icin): ", ip_buf, sizeof(ip_buf));
            int port = read_int("Hedef Port (-1 tum portlar icin): ", -1);
            read_line("Aksiyon (DROP / ALLOW): ", act_buf, sizeof(act_buf));
            read_line("Sebep: ", reason_buf, sizeof(reason_buf));

            FirewallRule rule;
            memset(&rule, 0, sizeof(rule));
            if (strcmp(ip_buf, "*") == 0 || strcmp(ip_buf, "0.0.0.0") == 0) {
                rule.ip = 0;
                safe_strncpy(rule.ip_str, "0.0.0.0", sizeof(rule.ip_str));
            } else if (!ip_str_to_u32(ip_buf, &rule.ip)) {
                printf("Gecersiz IPv4 adresi!\n");
                continue;
            } else {
                safe_strncpy(rule.ip_str, ip_buf, sizeof(rule.ip_str));
            }
            rule.port = port;
            rule.action = (strcmp(act_buf, "ALLOW") == 0 || strcmp(act_buf, "allow") == 0)
                              ? ACTION_ALLOW
                              : ACTION_DROP;
            safe_strncpy(rule.reason, reason_buf[0] ? reason_buf : "Manuel kural", sizeof(rule.reason));

            if (sim_add_firewall_rule(ctx, rule)) {
                printf("Kural eklendi/guncellendi.\n");
            } else {
                printf("Kural eklenemedi!\n");
            }
        } else if (ch == 3) {
            char ip_buf[MAX_IP_LEN];
            read_line("Silinecek Kural IP (* veya 0.0.0.0): ", ip_buf, sizeof(ip_buf));
            uint32_t ip = 0;
            if (strcmp(ip_buf, "*") != 0 && strcmp(ip_buf, "0.0.0.0") != 0) {
                if (!ip_str_to_u32(ip_buf, &ip)) {
                    printf("Gecersiz IPv4!\n");
                    continue;
                }
            }
            int port = read_int("Port (-1 tum portlar): ", -1);
            if (sim_remove_firewall_rule(ctx, ip, port)) {
                printf("Kural silindi.\n");
            } else {
                printf("Belirtilen kural bulunamadi.\n");
            }
        } else if (ch == 4) {
            UndoEntry undone;
            if (sim_undo_firewall(ctx, &undone)) {
                printf("Geri alindi: %s %s:%d (%s)\n",
                       (undone.type == UNDO_ADD) ? "Ekleme iptal edildi" : "Silme geri yuklendi",
                       undone.rule.ip_str, undone.rule.port, undone.rule.reason);
            } else {
                printf("Geri alinacak islem yok (Stack bos).\n");
            }
        }
    }
}

static void handle_trie_menu(const SimContext *ctx) {
    printf("\n--- Yonlendirme Tablosu (Binary Trie - LPM) ---\n");
    trie_print_all(&ctx->routing_table);

    char ip_buf[MAX_IP_LEN];
    read_line("\nSorgulanacak Hedef IP (bos gecmek icin Enter): ", ip_buf, sizeof(ip_buf));
    if (ip_buf[0] == '\0') {
        return;
    }
    uint32_t ip = 0;
    if (!ip_str_to_u32(ip_buf, &ip)) {
        printf("Gecersiz IPv4 adresi!\n");
        return;
    }
    int rid = -1;
    char prefix[MAX_IP_LEN] = "";
    if (trie_longest_prefix_match(&ctx->routing_table, ip, &rid, prefix, sizeof(prefix))) {
        printf("En uzun eslesen prefix: %s -> Hedef Router R%d\n", prefix, rid);
    } else {
        printf("Eslesen alt ag bulunamadi.\n");
    }
}

static void handle_single_packet(SimContext *ctx) {
    Packet pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.id = 9000 + ctx->log_count + 1;

    read_line("Kaynak IP (orn. 192.168.1.50): ", pkt.src_ip, sizeof(pkt.src_ip));
    if (!ip_str_to_u32(pkt.src_ip, &pkt.src_ip_u32)) {
        printf("Gecersiz kaynak IP!\n");
        return;
    }
    read_line("Hedef IP (orn. 10.0.5.20): ", pkt.dst_ip, sizeof(pkt.dst_ip));
    if (!ip_str_to_u32(pkt.dst_ip, &pkt.dst_ip_u32)) {
        printf("Gecersiz hedef IP!\n");
        return;
    }
    pkt.dst_port = read_int("Hedef Port (orn. 443): ", 443);
    char proto_buf[16];
    read_line("Protokol (TCP/UDP/ICMP): ", proto_buf, sizeof(proto_buf));
    pkt.protocol = str_to_protocol(proto_buf);
    pkt.priority = read_int("Oncelik (1=Acil .. 4=Arka Plan): ", 2);
    pkt.size_bytes = read_int("Boyut (Byte): ", 512);
    pkt.src_router = read_int("Giris Router ID (0..9): ", 0);

    PacketLog log_entry;
    sim_process_single_packet(ctx, &pkt, &log_entry, 1);
}

static void handle_batch_simulation(SimContext *ctx) {
    Packet *packets = NULL;
    int count = 0;
    if (csv_load_packets("data/packets.csv", &packets, &count) < 0) {
        printf("data/packets.csv okunamadi!\n");
        return;
    }

    sim_clear_logs(ctx);
    for (int i = 0; i < count; i++) {
        sim_enqueue_packet(ctx, packets[i]);
    }
    free(packets);

    printf("\n%d paket QoS Min-Heap (%d acil) ve FIFO Queue (%d normal) kuyruklarina alindi.\n",
           count, pheap_size(&ctx->qos_heap), pqueue_size(&ctx->std_queue));
    int verbose = read_int("Detayli paket izleri yazdirilsin mi? (1=Evet, 0=Hayir): ", 0);
    sim_run_queued(ctx, verbose ? 1 : 0);

    if (!verbose) {
        int delivered = 0, dropped = 0, unknown = 0, no_route = 0;
        for (int i = 0; i < ctx->log_count; i++) {
            if (ctx->logs[i].status == STATUS_DELIVERED) delivered++;
            else if (ctx->logs[i].status == STATUS_DROPPED_FIREWALL) dropped++;
            else if (ctx->logs[i].status == STATUS_UNKNOWN_SUBNET) unknown++;
            else no_route++;
        }
        printf("Tamamlandi: %d toplam | %d teslim | %d firewall drop | %d bilinmeyen ag | %d yol yok\n",
               ctx->log_count, delivered, dropped, unknown, no_route);
    }

    if (csv_export_logs("data/simulation_log.csv", ctx->logs, ctx->log_count)) {
        printf("Sonuclar data/simulation_log.csv dosyasina kaydedildi.\n");
    }
}

static void handle_link_toggle(SimContext *ctx) {
    int u = read_int("Birinci Router ID: ", -1);
    int v = read_int("Ikinci Router ID: ", -1);
    int active = read_int("Durum (1=Acik/UP, 0=Kopar/DOWN): ", 0);
    if (graph_set_link_status(&ctx->graph, u, v, active)) {
        printf("R%d <-> R%d baglantisi %s yapildi.\n", u, v, active ? "UP" : "DOWN");
    } else {
        printf("Belirtilen baglanti bulunamadi.\n");
    }
}

static void print_logs_preview(const PacketLog *logs, int n, int limit) {
    int show = (n < limit) ? n : limit;
    printf("  %-4s | %-15s -> %-15s | %-16s | %-8s | %s\n",
           "ID", "Kaynak IP", "Hedef IP", "Durum", "Gecikme", "Boyut");
    printf("  -----+-----------------+-----------------+------------------+----------+---------\n");
    for (int i = 0; i < show; i++) {
        printf("  %-4d | %-15s -> %-15s | %-16s | %6.2fms | %5d B\n",
               logs[i].packet.id,
               logs[i].packet.src_ip,
               logs[i].packet.dst_ip,
               status_to_str(logs[i].status),
               logs[i].dijkstra_latency_ms,
               logs[i].packet.size_bytes);
    }
}

static void handle_sort_search_menu(SimContext *ctx) {
    if (ctx->log_count == 0) {
        printf("Henuz log yok. Once 5. secenekle toplu simulasyonu calistirin.\n");
        return;
    }

    printf("\n--- Log Siralama & Binary Search (%d kayit) ---\n", ctx->log_count);
    printf("  1. Gecikmeye Gore Sirala (QuickSort vs MergeSort sure kiyasla)\n");
    printf("  2. ID'ye Gore Sirala + Binary Search ile Paket Bul\n");
    printf("  3. Boyuta Gore Sirala (MergeSort)\n");
    printf("  4. Gecikme Esigine Gore Binary Search (>= ms)\n");

    int ch = read_int("Secim: ", 1);
    if (ch == 1) {
        PacketLog *copy = (PacketLog *)malloc((size_t)ctx->log_count * sizeof(PacketLog));
        if (!copy) {
            return;
        }
        memcpy(copy, ctx->logs, (size_t)ctx->log_count * sizeof(PacketLog));

        double t0 = get_time_ms();
        quicksort_logs(ctx->logs, ctx->log_count, SORT_BY_LATENCY);
        double qs_ms = get_time_ms() - t0;

        t0 = get_time_ms();
        mergesort_logs(copy, ctx->log_count, SORT_BY_LATENCY);
        double ms_ms = get_time_ms() - t0;
        free(copy);

        printf("QuickSort: %.4f ms | MergeSort: %.4f ms\n", qs_ms, ms_ms);
        print_logs_preview(ctx->logs, ctx->log_count, 15);
    } else if (ch == 2) {
        quicksort_logs(ctx->logs, ctx->log_count, SORT_BY_ID);
        int target_id = read_int("Aranacak Paket ID: ", 1);
        int idx = binary_search_by_id(ctx->logs, ctx->log_count, target_id);
        if (idx >= 0) {
            const PacketLog *l = &ctx->logs[idx];
            printf("Bulundu [indeks %d]: #%d %s -> %s | %s | %.2f ms (%s)\n",
                   idx, l->packet.id, l->packet.src_ip, l->packet.dst_ip,
                   status_to_str(l->status), l->dijkstra_latency_ms, l->note);
        } else {
            printf("Paket #%d bulunamadi.\n", target_id);
        }
    } else if (ch == 3) {
        mergesort_logs(ctx->logs, ctx->log_count, SORT_BY_SIZE);
        print_logs_preview(ctx->logs, ctx->log_count, 15);
    } else if (ch == 4) {
        mergesort_logs(ctx->logs, ctx->log_count, SORT_BY_LATENCY);
        char buf[32];
        read_line("Minimum gecikme esigi (ms): ", buf, sizeof(buf));
        double thr = strtod(buf, NULL);
        int idx = binary_search_min_latency(ctx->logs, ctx->log_count, thr);
        if (idx >= 0) {
            printf("Ilk eslesen indeks %d (%.2f ms):\n", idx, ctx->logs[idx].dijkstra_latency_ms);
            print_logs_preview(&ctx->logs[idx], ctx->log_count - idx, 10);
        } else {
            printf("%.2f ms ve uzerinde paket bulunamadi.\n", thr);
        }
    }
}

#define TRACE_DEFAULT_PATH "gorsel/trace.js"

static void handle_trace_export(SimContext *ctx, const char *out_path) {
    if (trace_export(ctx, "data/packets.csv", out_path)) {
        printf("Gorsel kaydi %s dosyasina yazildi. gorsel/index.html dosyasini tarayicida acin.\n", out_path);
    } else {
        printf("Gorsel kaydi yazilamadi (%s). gorsel/ klasoru var mi?\n", out_path);
    }
}

int main(int argc, char **argv) {
    init_console_utf8();

    SimContext ctx;
    sim_init(&ctx);

    if (!sim_load_all(&ctx, "data")) {
        fprintf(stderr, "Hata: data/ klasorundeki CSV dosyalari yuklenemedi.\n");
        sim_free(&ctx);
        return 1;
    }

    /* Komut satiri: packet_sim.exe --trace [cikti_yolu] -> gorsel kaydini uretip cikar. */
    if (argc > 1 && strcmp(argv[1], "--trace") == 0) {
        const char *out_path = (argc > 2) ? argv[2] : TRACE_DEFAULT_PATH;
        int ok = trace_export(&ctx, "data/packets.csv", out_path);
        if (ok) {
            printf("Gorsel kaydi yazildi: %s\n", out_path);
        } else {
            fprintf(stderr, "Hata: gorsel kaydi yazilamadi: %s\n", out_path);
        }
        sim_free(&ctx);
        return ok ? 0 : 1;
    }

    printf("============================================================\n");
    printf("   Akilli Ag Paketi Yonlendirme ve Firewall Simulatoru\n");
    printf("   Router: %d | Link: %d | Rota: %d | Firewall Kurali: %d\n",
           ctx.graph.num_routers, ctx.graph.num_edges,
           ctx.routing_table.count, ctx.firewall.size);
    printf("============================================================\n");

    while (1) {
        printf("\n[ANA MENU]\n");
        printf("  1. Ag Topolojisini Goruntule (Graf - Adjacency List)\n");
        printf("  2. Firewall Kurallarini Yonet (AVL Tree + Stack Undo)\n");
        printf("  3. Yonlendirme Tablosu & IP LPM Sorgula (Binary Trie)\n");
        printf("  4. Tek Paket Gonder ve Adim Adim Izle\n");
        printf("  5. Toplu Paket Simulasyonu Calistir (CSV -> QoS + Export)\n");
        printf("  6. Kablo / Baglanti Kopar veya Tamir Et (Dinamik Graf)\n");
        printf("  7. Trafik Loglarini Sirala & Ara (QuickSort/MergeSort/BinSearch)\n");
        printf("  8. Zaman / Uzay Karmasikligi Tablosu\n");
        printf("  9. 10.000 Paket Performans Benchmark\n");
        printf(" 10. Gorsel Icin Simulasyon Kaydi Uret (gorsel/trace.js)\n");
        printf("  0. Cikis\n");

        int choice = read_int("Seciminiz: ", -1);
        switch (choice) {
            case 1:
                graph_print_topology(&ctx.graph);
                break;
            case 2:
                handle_firewall_menu(&ctx);
                break;
            case 3:
                handle_trie_menu(&ctx);
                break;
            case 4:
                handle_single_packet(&ctx);
                break;
            case 5:
                handle_batch_simulation(&ctx);
                break;
            case 6:
                handle_link_toggle(&ctx);
                break;
            case 7:
                handle_sort_search_menu(&ctx);
                break;
            case 8:
                sim_print_complexity_table();
                break;
            case 9:
                sim_run_benchmark(&ctx, 10000);
                break;
            case 10:
                handle_trace_export(&ctx, TRACE_DEFAULT_PATH);
                break;
            case 0:
                sim_free(&ctx);
                printf("Cikiliyor...\n");
                return 0;
            default:
                printf("Gecersiz secim!\n");
                break;
        }
    }
}
