#include "avl.h"

uint64_t firewall_make_key(uint32_t ip, int port) {
    int normalized_port = port;
    if (normalized_port < -1) {
        normalized_port = -1;
    } else if (normalized_port > 65535) {
        normalized_port = 65535;
    }
    return ((uint64_t)ip << 17) | (uint64_t)(normalized_port + 1);
}

static int node_height(const AVLNode *n) {
    return n ? n->height : 0;
}

static int max_int(int a, int b) {
    return (a > b) ? a : b;
}

static void update_height(AVLNode *n) {
    if (n) {
        n->height = 1 + max_int(node_height(n->left), node_height(n->right));
    }
}

static int balance_factor(const AVLNode *n) {
    if (!n) {
        return 0;
    }
    return node_height(n->left) - node_height(n->right);
}

static AVLNode *rotate_right(AVLNode *y) {
    AVLNode *x = y->left;
    AVLNode *t2 = x->right;

    x->right = y;
    y->left = t2;

    update_height(y);
    update_height(x);
    return x;
}

static AVLNode *rotate_left(AVLNode *x) {
    AVLNode *y = x->right;
    AVLNode *t2 = y->left;

    y->left = x;
    x->right = t2;

    update_height(x);
    update_height(y);
    return y;
}

static AVLNode *rebalance(AVLNode *node) {
    update_height(node);
    int bf = balance_factor(node);

    /* Left-Left */
    if (bf > 1 && balance_factor(node->left) >= 0) {
        return rotate_right(node);
    }
    /* Left-Right */
    if (bf > 1 && balance_factor(node->left) < 0) {
        node->left = rotate_left(node->left);
        return rotate_right(node);
    }
    /* Right-Right */
    if (bf < -1 && balance_factor(node->right) <= 0) {
        return rotate_left(node);
    }
    /* Right-Left */
    if (bf < -1 && balance_factor(node->right) > 0) {
        node->right = rotate_right(node->right);
        return rotate_left(node);
    }
    return node;
}

static AVLNode *create_node(uint64_t key, FirewallRule rule) {
    AVLNode *n = (AVLNode *)malloc(sizeof(AVLNode));
    if (!n) {
        return NULL;
    }
    n->key = key;
    n->rule = rule;
    n->height = 1;
    n->left = NULL;
    n->right = NULL;
    return n;
}

static AVLNode *insert_rec(AVLNode *node, uint64_t key, FirewallRule rule,
                           int *inserted, int *updated, int *oom) {
    if (!node) {
        AVLNode *created = create_node(key, rule);
        if (!created) {
            *oom = 1;
            return NULL;
        }
        *inserted = 1;
        return created;
    }

    if (key < node->key) {
        node->left = insert_rec(node->left, key, rule, inserted, updated, oom);
    } else if (key > node->key) {
        node->right = insert_rec(node->right, key, rule, inserted, updated, oom);
    } else {
        node->rule = rule;
        *updated = 1;
        return node;
    }

    if (*oom) {
        return node;
    }
    return rebalance(node);
}

static AVLNode *min_value_node(AVLNode *node) {
    AVLNode *curr = node;
    while (curr && curr->left) {
        curr = curr->left;
    }
    return curr;
}

static AVLNode *delete_rec(AVLNode *node, uint64_t key, int *deleted, FirewallRule *deleted_out) {
    if (!node) {
        return NULL;
    }

    if (key < node->key) {
        node->left = delete_rec(node->left, key, deleted, deleted_out);
    } else if (key > node->key) {
        node->right = delete_rec(node->right, key, deleted, deleted_out);
    } else {
        if (deleted_out && !(*deleted)) {
            *deleted_out = node->rule;
        }
        *deleted = 1;

        if (!node->left || !node->right) {
            AVLNode *temp = node->left ? node->left : node->right;
            free(node);
            return temp;
        }

        AVLNode *succ = min_value_node(node->right);
        node->key = succ->key;
        node->rule = succ->rule;
        /* Inorder successor kopyalandıktan sonra sağ alt ağaçtan kaldırılır */
        node->right = delete_rec(node->right, succ->key, deleted, NULL);
    }

    return rebalance(node);
}

void avl_init(AVLTree *tree) {
    if (!tree) {
        return;
    }
    tree->root = NULL;
    tree->size = 0;
}

int avl_insert(AVLTree *tree, FirewallRule rule, int *updated) {
    if (!tree) {
        return 0;
    }
    if (rule.ip_str[0] == '\0') {
        ip_u32_to_str(rule.ip, rule.ip_str, sizeof(rule.ip_str));
    }

    uint64_t key = firewall_make_key(rule.ip, rule.port);
    int inserted = 0;
    int is_updated = 0;
    int oom = 0;

    tree->root = insert_rec(tree->root, key, rule, &inserted, &is_updated, &oom);
    if (oom) {
        return 0;
    }
    if (inserted) {
        tree->size++;
    }
    if (updated) {
        *updated = is_updated;
    }
    return 1;
}

int avl_delete(AVLTree *tree, uint32_t ip, int port, FirewallRule *deleted_out) {
    if (!tree || !tree->root) {
        return 0;
    }
    uint64_t key = firewall_make_key(ip, port);
    int deleted = 0;
    tree->root = delete_rec(tree->root, key, &deleted, deleted_out);
    if (deleted) {
        tree->size--;
    }
    return deleted;
}

const FirewallRule *avl_search(const AVLTree *tree, uint32_t ip, int port) {
    if (!tree) {
        return NULL;
    }
    uint64_t key = firewall_make_key(ip, port);
    const AVLNode *curr = tree->root;
    while (curr) {
        if (key < curr->key) {
            curr = curr->left;
        } else if (key > curr->key) {
            curr = curr->right;
        } else {
            return &curr->rule;
        }
    }
    return NULL;
}

int avl_check_packet(const AVLTree *tree, uint32_t src_ip, int dst_port, FirewallRule *matched_out) {
    if (!tree) {
        return 0;
    }
    const FirewallRule *r = NULL;

    /* 1. Tam (IP, Port) kuralı */
    r = avl_search(tree, src_ip, dst_port);
    if (!r) {
        /* 2. IP + Tüm Portlar */
        r = avl_search(tree, src_ip, -1);
    }
    if (!r) {
        /* 3. Tüm IP'ler + Belirli Port */
        r = avl_search(tree, 0, dst_port);
    }

    if (r) {
        if (matched_out) {
            *matched_out = *r;
        }
        return 1;
    }
    return 0;
}

static void inorder_print_rec(const AVLNode *node, int *idx) {
    if (!node) {
        return;
    }
    inorder_print_rec(node->left, idx);
    (*idx)++;
    const char *ip_disp = (node->rule.ip == 0) ? "* (0.0.0.0)" : node->rule.ip_str;
    char port_disp[16];
    if (node->rule.port < 0) {
        snprintf(port_disp, sizeof(port_disp), "ALL");
    } else {
        snprintf(port_disp, sizeof(port_disp), "%d", node->rule.port);
    }
    printf("  %2d. %-16s | Port: %-5s | %-5s | %s\n",
           *idx, ip_disp, port_disp, action_to_str(node->rule.action), node->rule.reason);
    inorder_print_rec(node->right, idx);
}

void avl_inorder_print(const AVLTree *tree) {
    if (!tree || !tree->root) {
        printf("  (Firewall kural tablosu bos)\n");
        return;
    }
    int idx = 0;
    inorder_print_rec(tree->root, &idx);
}

int avl_get_height(const AVLTree *tree) {
    return (tree && tree->root) ? tree->root->height : 0;
}

static int verify_rec(const AVLNode *node, int has_min, uint64_t min_k,
                      int has_max, uint64_t max_k, int *count_out) {
    if (!node) {
        return 1;
    }
    if ((has_min && node->key <= min_k) || (has_max && node->key >= max_k)) {
        return 0;
    }

    int lh = node_height(node->left);
    int rh = node_height(node->right);
    if (node->height != 1 + max_int(lh, rh)) {
        return 0;
    }
    int bf = lh - rh;
    if (bf < -1 || bf > 1) {
        return 0;
    }

    (*count_out)++;
    return verify_rec(node->left, has_min, min_k, 1, node->key, count_out) &&
           verify_rec(node->right, 1, node->key, has_max, max_k, count_out);
}

int avl_verify_balance(const AVLTree *tree) {
    if (!tree) {
        return 0;
    }
    int count = 0;
    if (!verify_rec(tree->root, 0, 0, 0, 0, &count)) {
        return 0;
    }
    return count == tree->size;
}

static void free_rec(AVLNode *node) {
    if (!node) {
        return;
    }
    free_rec(node->left);
    free_rec(node->right);
    free(node);
}

void avl_free(AVLTree *tree) {
    if (!tree) {
        return;
    }
    free_rec(tree->root);
    tree->root = NULL;
    tree->size = 0;
}
