#ifndef COMMON_H
#define COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define MAX_IP_LEN 32
#define MAX_ROUTERS 64

typedef enum {
    PROTO_TCP = 0,
    PROTO_UDP = 1,
    PROTO_ICMP = 2
} Protocol;

typedef struct {
    int id;
    char src_ip[MAX_IP_LEN];
    char dst_ip[MAX_IP_LEN];
    int dst_port;
    Protocol protocol;
    int priority;    /* 1 = yuksek (acil), 5 = dusuk (normal) */
    int size_bytes;
    double latency_ms;
} Packet;

#endif /* COMMON_H */
