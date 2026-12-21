#include "graph.h"
#include "heap.h"
#include "queue.h"
#include <float.h>

static int is_valid_router(const Graph *g, int id) {
    return g && id >= 0 && id < MAX_ROUTERS && g->routers[id].id == id;
}

static int add_directed_edge(Graph *g, int u, int v, double latency_ms, int bandwidth_mbps, int active) {
    Edge *e = (Edge *)malloc(sizeof(Edge));
    if (!e) {
        return 0;
    }
    e->dest = v;
    e->latency_ms = latency_ms;
    e->bandwidth_mbps = bandwidth_mbps;
    e->active = active ? 1 : 0;
    e->next = g->routers[u].head;
    g->routers[u].head = e;
    return 1;
}

void graph_init(Graph *g) {
    if (!g) {
        return;
    }
    for (int i = 0; i < MAX_ROUTERS; i++) {
        g->routers[i].id = -1;
        g->routers[i].name[0] = '\0';
        g->routers[i].region[0] = '\0';
        g->routers[i].head = NULL;
    }
    g->num_routers = 0;
    g->num_edges = 0;
}

int graph_add_router(Graph *g, int id, const char *name, const char *region) {
    if (!g || id < 0 || id >= MAX_ROUTERS) {
        return 0;
    }
    if (g->routers[id].id == -1) {
        g->num_routers++;
    }
    g->routers[id].id = id;
    safe_strncpy(g->routers[id].name, name, sizeof(g->routers[id].name));
    safe_strncpy(g->routers[id].region, region, sizeof(g->routers[id].region));
    return 1;
}

int graph_add_link(Graph *g, int u, int v, double latency_ms, int bandwidth_mbps, int active) {
    if (!is_valid_router(g, u) || !is_valid_router(g, v) || u == v || latency_ms < 0.0) {
        return 0;
    }
    if (!add_directed_edge(g, u, v, latency_ms, bandwidth_mbps, active)) {
        return 0;
    }
    if (!add_directed_edge(g, v, u, latency_ms, bandwidth_mbps, active)) {
        /* Geri al: u->v az önce başa eklenmişti */
        Edge *first = g->routers[u].head;
        g->routers[u].head = first->next;
        free(first);
        return 0;
    }
    g->num_edges++;
    return 1;
}

static int set_directed_status(Graph *g, int u, int v, int active) {
    int updated = 0;
    for (Edge *e = g->routers[u].head; e != NULL; e = e->next) {
        if (e->dest == v) {
            e->active = active ? 1 : 0;
            updated = 1;
        }
    }
    return updated;
}

int graph_set_link_status(Graph *g, int u, int v, int active) {
    if (!is_valid_router(g, u) || !is_valid_router(g, v)) {
        return 0;
    }
    int a = set_directed_status(g, u, v, active);
    int b = set_directed_status(g, v, u, active);
    return (a && b) ? 1 : 0;
}

static void build_path(const int *parent, int src, int dst, RouteResult *out) {
    int rev[MAX_ROUTERS];
    int len = 0;
    int curr = dst;

    while (curr != -1 && len < MAX_ROUTERS) {
        rev[len++] = curr;
        if (curr == src) {
            break;
        }
        curr = parent[curr];
    }

    if (len == 0 || rev[len - 1] != src) {
        out->found = 0;
        out->path_len = 0;
        return;
    }

    for (int i = 0; i < len; i++) {
        out->path[i] = rev[len - 1 - i];
    }
    out->path_len = len;
    out->hop_count = len - 1;
    out->found = 1;
}

int graph_dijkstra(const Graph *g, int src, int dst, RouteResult *out) {
    if (!out) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    if (!is_valid_router(g, src) || !is_valid_router(g, dst)) {
        return 0;
    }

    if (src == dst) {
        out->found = 1;
        out->total_latency = 0.0;
        out->hop_count = 0;
        out->path[0] = src;
        out->path_len = 1;
        return 1;
    }

    double dist[MAX_ROUTERS];
    int parent[MAX_ROUTERS];
    int visited[MAX_ROUTERS];

    for (int i = 0; i < MAX_ROUTERS; i++) {
        dist[i] = DBL_MAX;
        parent[i] = -1;
        visited[i] = 0;
    }

    DijkstraHeap heap;
    dheap_init(&heap);

    dist[src] = 0.0;
    dheap_push(&heap, src, 0.0);

    while (!dheap_is_empty(&heap)) {
        int u = -1;
        double d = 0.0;
        dheap_pop(&heap, &u, &d);

        if (visited[u]) {
            continue;
        }
        visited[u] = 1;
        out->visit_order[out->visit_count++] = u;

        if (u == dst) {
            break;
        }

        for (const Edge *e = g->routers[u].head; e != NULL; e = e->next) {
            if (!e->active) {
                continue;
            }
            int v = e->dest;
            if (!visited[v] && dist[u] + e->latency_ms < dist[v]) {
                dist[v] = dist[u] + e->latency_ms;
                parent[v] = u;
                dheap_push(&heap, v, dist[v]);
            }
        }
    }

    dheap_free(&heap);

    if (dist[dst] >= DBL_MAX / 2.0) {
        return 0;
    }

    build_path(parent, src, dst, out);
    if (out->found) {
        out->total_latency = dist[dst];
    }
    return out->found;
}

int graph_bfs(const Graph *g, int src, int dst, RouteResult *out) {
    if (!out) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    if (!is_valid_router(g, src) || !is_valid_router(g, dst)) {
        return 0;
    }

    if (src == dst) {
        out->found = 1;
        out->total_latency = 0.0;
        out->hop_count = 0;
        out->path[0] = src;
        out->path_len = 1;
        return 1;
    }

    int visited[MAX_ROUTERS];
    int parent[MAX_ROUTERS];
    double edge_lat[MAX_ROUTERS];

    for (int i = 0; i < MAX_ROUTERS; i++) {
        visited[i] = 0;
        parent[i] = -1;
        edge_lat[i] = 0.0;
    }

    IntQueue q;
    iqueue_init(&q, MAX_ROUTERS);

    visited[src] = 1;
    iqueue_enqueue(&q, src);

    int reached = 0;
    while (!iqueue_is_empty(&q)) {
        int u = -1;
        iqueue_dequeue(&q, &u);
        out->visit_order[out->visit_count++] = u;
        if (u == dst) {
            reached = 1;
            break;
        }
        for (const Edge *e = g->routers[u].head; e != NULL; e = e->next) {
            if (!e->active) {
                continue;
            }
            int v = e->dest;
            if (!visited[v]) {
                visited[v] = 1;
                parent[v] = u;
                edge_lat[v] = e->latency_ms;
                iqueue_enqueue(&q, v);
            }
        }
    }

    iqueue_free(&q);

    if (!reached) {
        return 0;
    }

    build_path(parent, src, dst, out);
    if (out->found) {
        double total = 0.0;
        for (int i = 1; i < out->path_len; i++) {
            total += edge_lat[out->path[i]];
        }
        out->total_latency = total;
    }
    return out->found;
}

void graph_print_topology(const Graph *g) {
    if (!g || g->num_routers == 0) {
        printf("  (Ag topolojisi bos)\n");
        return;
    }
    printf("  Toplam Router: %d | Toplam Baglanti: %d\n", g->num_routers, g->num_edges);
    for (int i = 0; i < MAX_ROUTERS; i++) {
        if (g->routers[i].id == -1) {
            continue;
        }
        printf("  [R%d] %-18s (%s) -> ",
               g->routers[i].id, g->routers[i].name, g->routers[i].region);
        const Edge *e = g->routers[i].head;
        if (!e) {
            printf("(baglanti yok)");
        }
        while (e) {
            printf("R%d(%.1fms,%dMbps,%s)",
                   e->dest, e->latency_ms, e->bandwidth_mbps,
                   e->active ? "UP" : "DOWN");
            if (e->next) {
                printf(", ");
            }
            e = e->next;
        }
        printf("\n");
    }
}

void graph_free(Graph *g) {
    if (!g) {
        return;
    }
    for (int i = 0; i < MAX_ROUTERS; i++) {
        Edge *curr = g->routers[i].head;
        while (curr) {
            Edge *next = curr->next;
            free(curr);
            curr = next;
        }
        g->routers[i].head = NULL;
        g->routers[i].id = -1;
    }
    g->num_routers = 0;
    g->num_edges = 0;
}
