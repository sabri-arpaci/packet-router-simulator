#ifndef COMMON_H
#define COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_IP_LEN 32
#define MAX_NAME_LEN 48
#define MAX_REASON_LEN 64
#define MAX_NOTE_LEN 96
#define MAX_ROUTERS 64

typedef enum {
    PROTO_TCP = 0,
    PROTO_UDP = 1,
    PROTO_ICMP = 2
} Protocol;

typedef enum {
    ACTION_ALLOW = 0,
    ACTION_DROP = 1
} RuleAction;

typedef enum {
    STATUS_DELIVERED = 0,
    STATUS_DROPPED_FIREWALL = 1,
    STATUS_NO_ROUTE = 2,
    STATUS_UNKNOWN_SUBNET = 3
} PacketStatus;

typedef struct {
    int id;
    char src_ip[MAX_IP_LEN];
    char dst_ip[MAX_IP_LEN];
    uint32_t src_ip_u32;
    uint32_t dst_ip_u32;
    int dst_port;
    Protocol protocol;
    int priority; /* 1=Acil/Kritik, 2=Ses/Video, 3=Normal, 4=Arka Plan */
    int size_bytes;
    int src_router;
} Packet;

typedef struct {
    Packet packet;
    PacketStatus status;
    int dst_router;
    char matched_prefix[MAX_IP_LEN];
    double dijkstra_latency_ms;
    int dijkstra_hops;
    int bfs_hops;
    int path[MAX_ROUTERS];
    int path_len;
    char note[MAX_NOTE_LEN];
} PacketLog;

/**
 * IPv4 metnini ("192.168.1.1") 32-bit unsigned tamsayıya çevirir.
 * Geçerli ise 1, geçersiz ise 0 döner.
 */
int ip_str_to_u32(const char *ip_str, uint32_t *out);

/**
 * 32-bit IPv4 değerini noktalı metin formatına çevirir.
 */
void ip_u32_to_str(uint32_t ip, char *buf, size_t buf_size);

const char *protocol_to_str(Protocol p);
Protocol str_to_protocol(const char *s);
const char *status_to_str(PacketStatus s);
const char *action_to_str(RuleAction a);

/**
 * Hedef tamponu her zaman null-terminated bırakan güvenli kopyalama.
 */
void safe_strncpy(char *dst, const char *src, size_t dst_size);

/**
 * Yüksek çözünürlüklü milisaniye zamanlayıcı.
 */
double get_time_ms(void);

/**
 * Windows konsol çıkışını UTF-8 olarak ayarlar.
 */
void init_console_utf8(void);

#endif /* COMMON_H */
