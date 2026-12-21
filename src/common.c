#include "common.h"
#include <ctype.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <time.h>
#endif

int ip_str_to_u32(const char *ip_str, uint32_t *out) {
    if (!ip_str || !out) {
        return 0;
    }

    uint32_t octets[4] = {0, 0, 0, 0};
    const char *p = ip_str;

    for (int i = 0; i < 4; i++) {
        if (!isdigit((unsigned char)*p)) {
            return 0;
        }
        if (p[0] == '0' && isdigit((unsigned char)p[1])) {
            return 0; /* Leading zero reddi */
        }

        unsigned long val = 0;
        int digits = 0;
        while (isdigit((unsigned char)*p)) {
            val = val * 10 + (unsigned long)(*p - '0');
            if (val > 255) {
                return 0;
            }
            p++;
            digits++;
        }
        if (digits == 0 || digits > 3) {
            return 0;
        }
        octets[i] = (uint32_t)val;

        if (i < 3) {
            if (*p != '.') {
                return 0;
            }
            p++;
        }
    }

    if (*p != '\0') {
        return 0;
    }

    *out = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
    return 1;
}

void ip_u32_to_str(uint32_t ip, char *buf, size_t buf_size) {
    if (!buf || buf_size == 0) {
        return;
    }
    snprintf(buf, buf_size, "%u.%u.%u.%u",
             (unsigned)((ip >> 24) & 0xFFu),
             (unsigned)((ip >> 16) & 0xFFu),
             (unsigned)((ip >> 8) & 0xFFu),
             (unsigned)(ip & 0xFFu));
}

const char *protocol_to_str(Protocol p) {
    switch (p) {
        case PROTO_TCP:  return "TCP";
        case PROTO_UDP:  return "UDP";
        case PROTO_ICMP: return "ICMP";
        default:         return "UNKNOWN";
    }
}

Protocol str_to_protocol(const char *s) {
    if (!s) {
        return PROTO_TCP;
    }
    if (strcmp(s, "UDP") == 0 || strcmp(s, "udp") == 0) {
        return PROTO_UDP;
    }
    if (strcmp(s, "ICMP") == 0 || strcmp(s, "icmp") == 0) {
        return PROTO_ICMP;
    }
    return PROTO_TCP;
}

const char *status_to_str(PacketStatus s) {
    switch (s) {
        case STATUS_DELIVERED:        return "DELIVERED";
        case STATUS_DROPPED_FIREWALL: return "DROPPED_FIREWALL";
        case STATUS_NO_ROUTE:         return "NO_ROUTE";
        case STATUS_UNKNOWN_SUBNET:   return "UNKNOWN_SUBNET";
        default:                      return "UNKNOWN";
    }
}

const char *action_to_str(RuleAction a) {
    return (a == ACTION_DROP) ? "DROP" : "ALLOW";
}

void safe_strncpy(char *dst, const char *src, size_t dst_size) {
    if (!dst || dst_size == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, dst_size, "%s", src);
}

double get_time_ms(void) {
#ifdef _WIN32
    static LARGE_INTEGER freq;
    static int initialized = 0;
    if (!initialized) {
        QueryPerformanceFrequency(&freq);
        initialized = 1;
    }
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (double)now.QuadPart * 1000.0 / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
#endif
}

void init_console_utf8(void) {
#ifdef _WIN32
    SetConsoleOutputCP(65001);
#endif
}
