#include "trie.h"

static TrieNode *create_trie_node(void) {
    TrieNode *node = (TrieNode *)calloc(1, sizeof(TrieNode));
    if (node) {
        node->router_id = -1;
    }
    return node;
}

static int parse_cidr(const char *cidr_str, uint32_t *ip_out, int *prefix_out) {
    if (!cidr_str || !ip_out || !prefix_out) {
        return 0;
    }

    char buf[MAX_IP_LEN];
    safe_strncpy(buf, cidr_str, sizeof(buf));

    char *slash = strchr(buf, '/');
    if (!slash) {
        return 0;
    }
    *slash = '\0';
    const char *prefix_str = slash + 1;
    if (*prefix_str == '\0') {
        return 0;
    }

    char *endptr = NULL;
    long pfx = strtol(prefix_str, &endptr, 10);
    if (*endptr != '\0' || pfx < 0 || pfx > 32) {
        return 0;
    }

    uint32_t ip = 0;
    if (!ip_str_to_u32(buf, &ip)) {
        return 0;
    }

    *ip_out = ip;
    *prefix_out = (int)pfx;
    return 1;
}

void trie_init(Trie *t) {
    if (!t) {
        return;
    }
    t->root = create_trie_node();
    t->count = 0;
}

int trie_insert(Trie *t, const char *cidr_str, int router_id) {
    if (!t) {
        return 0;
    }
    if (!t->root) {
        t->root = create_trie_node();
        if (!t->root) {
            return 0;
        }
    }

    uint32_t ip = 0;
    int prefix_len = 0;
    if (!parse_cidr(cidr_str, &ip, &prefix_len)) {
        return 0;
    }

    TrieNode *curr = t->root;
    for (int i = 0; i < prefix_len; i++) {
        int bit = (int)((ip >> (31 - i)) & 1u);
        if (!curr->children[bit]) {
            curr->children[bit] = create_trie_node();
            if (!curr->children[bit]) {
                return 0;
            }
        }
        curr = curr->children[bit];
    }

    if (!curr->is_route) {
        t->count++;
    }
    curr->is_route = 1;
    curr->router_id = router_id;
    curr->prefix_len = prefix_len;
    safe_strncpy(curr->cidr, cidr_str, sizeof(curr->cidr));
    return 1;
}

int trie_longest_prefix_match(const Trie *t, uint32_t ip, int *router_id_out,
                              char *matched_cidr_out, size_t cidr_size) {
    if (!t || !t->root) {
        return 0;
    }

    const TrieNode *curr = t->root;
    const TrieNode *best = NULL;

    if (curr->is_route) {
        best = curr;
    }

    for (int i = 0; i < 32 && curr; i++) {
        int bit = (int)((ip >> (31 - i)) & 1u);
        curr = curr->children[bit];
        if (curr && curr->is_route) {
            best = curr;
        }
    }

    if (!best) {
        return 0;
    }

    if (router_id_out) {
        *router_id_out = best->router_id;
    }
    if (matched_cidr_out && cidr_size > 0) {
        safe_strncpy(matched_cidr_out, best->cidr, cidr_size);
    }
    return 1;
}

static int node_is_empty(const TrieNode *n) {
    return n && !n->is_route && !n->children[0] && !n->children[1];
}

static int delete_rec(TrieNode *node, uint32_t ip, int depth, int prefix_len, int *deleted) {
    if (!node) {
        return 0;
    }
    if (depth == prefix_len) {
        if (node->is_route) {
            node->is_route = 0;
            node->router_id = -1;
            node->prefix_len = 0;
            node->cidr[0] = '\0';
            *deleted = 1;
        }
        return node_is_empty(node);
    }

    int bit = (int)((ip >> (31 - depth)) & 1u);
    if (delete_rec(node->children[bit], ip, depth + 1, prefix_len, deleted)) {
        free(node->children[bit]);
        node->children[bit] = NULL;
    }
    return node_is_empty(node);
}

int trie_delete(Trie *t, const char *cidr_str) {
    if (!t || !t->root) {
        return 0;
    }
    uint32_t ip = 0;
    int prefix_len = 0;
    if (!parse_cidr(cidr_str, &ip, &prefix_len)) {
        return 0;
    }

    int deleted = 0;
    (void)delete_rec(t->root, ip, 0, prefix_len, &deleted);
    if (deleted) {
        t->count--;
    }
    return deleted;
}

static void print_dfs(const TrieNode *node, int *idx) {
    if (!node) {
        return;
    }
    if (node->is_route) {
        (*idx)++;
        printf("  %2d. %-20s -> Router R%d (/%d)\n",
               *idx, node->cidr, node->router_id, node->prefix_len);
    }
    print_dfs(node->children[0], idx);
    print_dfs(node->children[1], idx);
}

void trie_print_all(const Trie *t) {
    if (!t || !t->root || t->count == 0) {
        printf("  (Yonlendirme tablosu bos)\n");
        return;
    }
    int idx = 0;
    print_dfs(t->root, &idx);
}

static void free_trie_rec(TrieNode *node) {
    if (!node) {
        return;
    }
    free_trie_rec(node->children[0]);
    free_trie_rec(node->children[1]);
    free(node);
}

void trie_free(Trie *t) {
    if (!t) {
        return;
    }
    free_trie_rec(t->root);
    t->root = NULL;
    t->count = 0;
}
