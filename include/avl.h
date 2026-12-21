#ifndef AVL_H
#define AVL_H

#include "common.h"

typedef struct {
    uint32_t ip;                    /* 0 = tum IP'ler (wildcard) */
    char ip_str[MAX_IP_LEN];
    int port;                       /* -1 = tum portlar (wildcard) */
    RuleAction action;
    char reason[MAX_REASON_LEN];
} FirewallRule;

typedef struct AVLNode {
    uint64_t key;
    FirewallRule rule;
    int height;
    struct AVLNode *left;
    struct AVLNode *right;
} AVLNode;

typedef struct {
    AVLNode *root;
    int size;
} AVLTree;

/**
 * IP ve port bilgisinden benzersiz 64-bit arama anahtarı üretir.
 */
uint64_t firewall_make_key(uint32_t ip, int port);

void avl_init(AVLTree *tree);

/**
 * Kural ekler veya aynı (ip, port) anahtarı varsa kuralı günceller.
 * Başarılı ise 1, bellek hatası varsa 0 döner.
 */
int avl_insert(AVLTree *tree, FirewallRule rule, int *updated);

/**
 * Verilen (ip, port) kuralını siler. Silinen kural varsa deleted_out'a yazar.
 * Silindiyse 1, bulunamadıysa 0 döner.
 */
int avl_delete(AVLTree *tree, uint32_t ip, int port, FirewallRule *deleted_out);

/**
 * Kesin (ip, port) eşleşmesi arar. Bulunamazsa NULL döner.
 */
const FirewallRule *avl_search(const AVLTree *tree, uint32_t ip, int port);

/**
 * Gelen paketi 3 kademede (IP+Port -> IP+* -> *+Port) kontrol eder.
 * Eşleşen kural bulunursa matched_out'a yazar ve 1 döner; yoksa 0 döner.
 */
int avl_check_packet(const AVLTree *tree, uint32_t src_ip, int dst_port, FirewallRule *matched_out);

void avl_inorder_print(const AVLTree *tree);
int avl_get_height(const AVLTree *tree);

/**
 * Tüm alt ağaçlarda BST sırasını ve |balance_factor| <= 1 koşulunu doğrular.
 */
int avl_verify_balance(const AVLTree *tree);

void avl_free(AVLTree *tree);

#endif /* AVL_H */
