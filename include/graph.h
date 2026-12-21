#ifndef GRAPH_H
#define GRAPH_H

#include "common.h"

typedef struct Edge {
    int dest;
    double latency_ms;
    int bandwidth_mbps;
    int active;
    struct Edge *next;
} Edge;

typedef struct {
    int id;
    char name[MAX_NAME_LEN];
    char region[MAX_NAME_LEN];
    Edge *head;
} Router;

typedef struct {
    Router routers[MAX_ROUTERS];
    int num_routers;
    int num_edges;
} Graph;

typedef struct {
    int found;
    double total_latency;
    int hop_count;
    int path[MAX_ROUTERS];
    int path_len;
    int visit_order[MAX_ROUTERS]; /* Dijkstra: kesinlesme sirasi, BFS: kuyruktan cikis sirasi */
    int visit_count;
} RouteResult;

void graph_init(Graph *g);
int graph_add_router(Graph *g, int id, const char *name, const char *region);
int graph_add_link(Graph *g, int u, int v, double latency_ms, int bandwidth_mbps, int active);
int graph_set_link_status(Graph *g, int u, int v, int active);
int graph_dijkstra(const Graph *g, int src, int dst, RouteResult *out);
int graph_bfs(const Graph *g, int src, int dst, RouteResult *out);
void graph_print_topology(const Graph *g);
void graph_free(Graph *g);

#endif /* GRAPH_H */
