#ifndef TRIE_H
#define TRIE_H

#include "common.h"

typedef struct TrieNode {
    struct TrieNode *children[2];
    int is_route;
    int router_id;
    int prefix_len;
    char cidr[MAX_IP_LEN];
} TrieNode;

typedef struct {
    TrieNode *root;
    int count;
} Trie;

void trie_init(Trie *t);

/**
 * CIDR formatında alt ağ rotası ekler (örn: "10.0.5.0/24").
 * Başarılıysa 1, geçersiz format veya bellek hatasında 0 döner.
 */
int trie_insert(Trie *t, const char *cidr_str, int router_id);

/**
 * Verilen 32-bit IP için en uzun önek eşleşmesini (Longest Prefix Match) bulur.
 * Eşleşme varsa 1, yoksa 0 döner.
 */
int trie_longest_prefix_match(const Trie *t, uint32_t ip, int *router_id_out,
                              char *matched_cidr_out, size_t cidr_size);

/**
 * Verilen CIDR rotasını Trie'den siler. Silindiyse 1, yoksa 0 döner.
 */
int trie_delete(Trie *t, const char *cidr_str);

void trie_print_all(const Trie *t);
void trie_free(Trie *t);

#endif /* TRIE_H */
