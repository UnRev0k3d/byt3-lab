/* Network helpers. Safety rules baked in:
 *  - nothing happens unless this machine has an address in 10.10.10.0/24
 *  - TCP connects only to 10.10.10.1
 *  - DNS lookups only for names ending in .test (visible in Wireshark / INetSim)
 *  - server replies are counted and thrown away, never acted on
 */
#ifndef BYT3LAB_NET_H
#define BYT3LAB_NET_H
#include "common.h"

#ifdef _WIN32
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#define SOCKET int
#define INVALID_SOCKET (-1)
#define closesocket close
#endif

static inline int lab_is_lab_addr(const void *addr_network_order) {
    const unsigned char *b = (const unsigned char *)addr_network_order;
    return b[0] == 10 && b[1] == 10 && b[2] == 10;
}

static inline int lab_on_lab_network(void) {
    int found = 0;
#ifdef _WIN32
    ULONG size = 0;
    if (GetIpAddrTable(NULL, &size, FALSE) != ERROR_INSUFFICIENT_BUFFER) return 0;
    MIB_IPADDRTABLE *t = (MIB_IPADDRTABLE *)malloc(size);
    if (t && GetIpAddrTable(t, &size, FALSE) == NO_ERROR) {
        for (DWORD i = 0; i < t->dwNumEntries; ++i)
            if (lab_is_lab_addr(&t->table[i].dwAddr)) found = 1;
    }
    free(t);
#else
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0) return 0;
    for (struct ifaddrs *p = list; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        if (lab_is_lab_addr(&((struct sockaddr_in *)p->ifa_addr)->sin_addr)) found = 1;
    }
    freeifaddrs(list);
#endif
    return found;
}

/* Returns 0 (and explains) when the sample must not touch the network. */
static inline int lab_require_lab_network(void) {
    if (lab_on_lab_network()) return 1;
    puts("not on the lab network (no 10.10.10.x address): exiting without any network activity.");
    return 0;
}

static inline long lab_send_to_lab(const char *host, const char *request, size_t len) {
    size_t n = strlen(host);
    if (n < 6 || strcmp(host + n - 5, ".test") != 0) return -1;
    if (!lab_on_lab_network()) return -1;
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    DWORD timeout = 3000;
#else
    struct timeval timeout = { 3, 0 };
#endif
    /* The lookup is only there to be observed; the answer never picks the destination. */
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, NULL, NULL, &res) == 0 && res) freeaddrinfo(res);

    long total = -1;
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s != INVALID_SOCKET) {
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(80);
        dst.sin_addr.s_addr = inet_addr("10.10.10.1");
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, sizeof(timeout));
        if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) == 0 && send(s, request, (int)len, 0) == (long)len) {
            char sink[512];
            total = 0;
            for (int i = 0; i < 64; ++i) {
                long got = recv(s, sink, sizeof(sink), 0);
                if (got <= 0) break;
                total += got;
            }
        }
        closesocket(s);
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return total;
}

#endif /* BYT3LAB_NET_H */
