#ifndef CSV_IO_H
#define CSV_IO_H

#include "avl.h"
#include "graph.h"
#include "trie.h"

int csv_load_routers(Graph *g, const char *path);
int csv_load_links(Graph *g, const char *path);
int csv_load_routes(Trie *t, const char *path);
int csv_load_firewall(AVLTree *avl, const char *path);
int csv_load_packets(const char *path, Packet **out_packets, int *out_count);
int csv_export_logs(const char *path, const PacketLog *logs, int count);

#endif /* CSV_IO_H */
