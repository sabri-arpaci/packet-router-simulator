#include "csv_io.h"
#include <ctype.h>

static char *trim_whitespace(char *s) {
    while (*s && isspace((unsigned char)*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static int split_csv(char *line, char *fields[], int max_fields) {
    int count = 0;
    char *p = line;
    while (count < max_fields) {
        fields[count++] = trim_whitespace(p);
        char *comma = strchr(p, ',');
        if (!comma) {
            break;
        }
        *comma = '\0';
        fields[count - 1] = trim_whitespace(fields[count - 1]);
        p = comma + 1;
    }
    return count;
}

static int is_skip_line(const char *trimmed) {
    return (trimmed[0] == '\0' || trimmed[0] == '#');
}

int csv_load_routers(Graph *g, const char *path) {
    if (!g || !path) {
        return -1;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }

    char line[512];
    int loaded = 0;
    int first_data = 1;
    while (fgets(line, sizeof(line), fp)) {
        char *trimmed = trim_whitespace(line);
        if (is_skip_line(trimmed)) {
            continue;
        }
        if (first_data) {
            first_data = 0;
            if (!isdigit((unsigned char)trimmed[0])) {
                continue; /* CSV header satırını atla */
            }
        }
        char *fields[4];
        if (split_csv(trimmed, fields, 4) < 3) {
            continue;
        }
        int id = (int)strtol(fields[0], NULL, 10);
        if (graph_add_router(g, id, fields[1], fields[2])) {
            loaded++;
        }
    }

    fclose(fp);
    return loaded;
}

int csv_load_links(Graph *g, const char *path) {
    if (!g || !path) {
        return -1;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }

    char line[512];
    int loaded = 0;
    int first_data = 1;
    while (fgets(line, sizeof(line), fp)) {
        char *trimmed = trim_whitespace(line);
        if (is_skip_line(trimmed)) {
            continue;
        }
        if (first_data) {
            first_data = 0;
            if (!isdigit((unsigned char)trimmed[0])) {
                continue;
            }
        }
        char *fields[6];
        if (split_csv(trimmed, fields, 6) < 5) {
            continue;
        }
        int u = (int)strtol(fields[0], NULL, 10);
        int v = (int)strtol(fields[1], NULL, 10);
        double latency = strtod(fields[2], NULL);
        int bw = (int)strtol(fields[3], NULL, 10);
        int active = (int)strtol(fields[4], NULL, 10);
        if (graph_add_link(g, u, v, latency, bw, active)) {
            loaded++;
        }
    }

    fclose(fp);
    return loaded;
}

int csv_load_routes(Trie *t, const char *path) {
    if (!t || !path) {
        return -1;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }

    char line[512];
    int loaded = 0;
    int first_data = 1;
    while (fgets(line, sizeof(line), fp)) {
        char *trimmed = trim_whitespace(line);
        if (is_skip_line(trimmed)) {
            continue;
        }
        if (first_data) {
            first_data = 0;
            if (!isdigit((unsigned char)trimmed[0])) {
                continue;
            }
        }
        char *fields[3];
        if (split_csv(trimmed, fields, 3) < 2) {
            continue;
        }
        int router_id = (int)strtol(fields[1], NULL, 10);
        if (trie_insert(t, fields[0], router_id)) {
            loaded++;
        }
    }

    fclose(fp);
    return loaded;
}

int csv_load_firewall(AVLTree *avl, const char *path) {
    if (!avl || !path) {
        return -1;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }

    char line[512];
    int loaded = 0;
    int first_data = 1;
    while (fgets(line, sizeof(line), fp)) {
        char *trimmed = trim_whitespace(line);
        if (is_skip_line(trimmed)) {
            continue;
        }
        if (first_data) {
            first_data = 0;
            if (strncmp(trimmed, "ip,", 3) == 0 || strncmp(trimmed, "IP,", 3) == 0) {
                continue;
            }
        }
        char *fields[5];
        if (split_csv(trimmed, fields, 5) < 4) {
            continue;
        }

        FirewallRule rule;
        memset(&rule, 0, sizeof(rule));

        if (strcmp(fields[0], "*") == 0 || strcmp(fields[0], "0.0.0.0") == 0) {
            rule.ip = 0;
            safe_strncpy(rule.ip_str, "0.0.0.0", sizeof(rule.ip_str));
        } else {
            if (!ip_str_to_u32(fields[0], &rule.ip)) {
                continue;
            }
            safe_strncpy(rule.ip_str, fields[0], sizeof(rule.ip_str));
        }

        if (strcmp(fields[1], "*") == 0) {
            rule.port = -1;
        } else {
            rule.port = (int)strtol(fields[1], NULL, 10);
        }

        rule.action = (strcmp(fields[2], "ALLOW") == 0 || strcmp(fields[2], "allow") == 0)
                          ? ACTION_ALLOW
                          : ACTION_DROP;
        safe_strncpy(rule.reason, fields[3], sizeof(rule.reason));

        if (avl_insert(avl, rule, NULL)) {
            loaded++;
        }
    }

    fclose(fp);
    return loaded;
}

int csv_load_packets(const char *path, Packet **out_packets, int *out_count) {
    if (!path || !out_packets || !out_count) {
        return -1;
    }
    *out_packets = NULL;
    *out_count = 0;

    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }

    int cap = 32;
    int count = 0;
    Packet *arr = (Packet *)malloc((size_t)cap * sizeof(Packet));
    if (!arr) {
        fclose(fp);
        return -1;
    }

    char line[512];
    int first_data = 1;
    while (fgets(line, sizeof(line), fp)) {
        char *trimmed = trim_whitespace(line);
        if (is_skip_line(trimmed)) {
            continue;
        }
        if (first_data) {
            first_data = 0;
            if (!isdigit((unsigned char)trimmed[0])) {
                continue;
            }
        }
        char *fields[9];
        if (split_csv(trimmed, fields, 9) < 8) {
            continue;
        }

        Packet pkt;
        memset(&pkt, 0, sizeof(pkt));
        pkt.id = (int)strtol(fields[0], NULL, 10);
        safe_strncpy(pkt.src_ip, fields[1], sizeof(pkt.src_ip));
        safe_strncpy(pkt.dst_ip, fields[2], sizeof(pkt.dst_ip));
        if (!ip_str_to_u32(pkt.src_ip, &pkt.src_ip_u32) ||
            !ip_str_to_u32(pkt.dst_ip, &pkt.dst_ip_u32)) {
            continue;
        }
        pkt.dst_port = (int)strtol(fields[3], NULL, 10);
        pkt.protocol = str_to_protocol(fields[4]);
        pkt.priority = (int)strtol(fields[5], NULL, 10);
        pkt.size_bytes = (int)strtol(fields[6], NULL, 10);
        pkt.src_router = (int)strtol(fields[7], NULL, 10);

        if (count >= cap) {
            cap *= 2;
            Packet *grown = (Packet *)realloc(arr, (size_t)cap * sizeof(Packet));
            if (!grown) {
                free(arr);
                fclose(fp);
                return -1;
            }
            arr = grown;
        }
        arr[count++] = pkt;
    }

    fclose(fp);
    *out_packets = arr;
    *out_count = count;
    return count;
}

int csv_export_logs(const char *path, const PacketLog *logs, int count) {
    if (!path || (!logs && count > 0)) {
        return 0;
    }
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return 0;
    }

    fprintf(fp, "id,src_ip,dst_ip,dst_port,protocol,priority,size_bytes,src_router,dst_router,matched_prefix,status,dijkstra_latency_ms,dijkstra_hops,bfs_hops,path,note\n");
    for (int i = 0; i < count; i++) {
        const PacketLog *l = &logs[i];
        char path_buf[256] = "-";
        if (l->path_len > 0) {
            path_buf[0] = '\0';
            for (int j = 0; j < l->path_len; j++) {
                char seg[16];
                snprintf(seg, sizeof(seg), "%sR%d", (j > 0) ? "->" : "", l->path[j]);
                if (strlen(path_buf) + strlen(seg) + 1 < sizeof(path_buf)) {
                    strcat(path_buf, seg);
                }
            }
        }
        fprintf(fp, "%d,%s,%s,%d,%s,%d,%d,%d,%d,%s,%s,%.2f,%d,%d,%s,%s\n",
                l->packet.id,
                l->packet.src_ip,
                l->packet.dst_ip,
                l->packet.dst_port,
                protocol_to_str(l->packet.protocol),
                l->packet.priority,
                l->packet.size_bytes,
                l->packet.src_router,
                l->dst_router,
                l->matched_prefix[0] ? l->matched_prefix : "-",
                status_to_str(l->status),
                l->dijkstra_latency_ms,
                l->dijkstra_hops,
                l->bfs_hops,
                path_buf,
                l->note);
    }

    fclose(fp);
    return 1;
}
