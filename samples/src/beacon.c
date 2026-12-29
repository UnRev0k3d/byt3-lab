/* HTTP beacon simulator: lab network only, dummy data only, replies ignored. */
#include "net.h"
#include "params.h"

static void b64(const unsigned char *in, size_t n, char *out) {
    static const char a[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < n) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        *out++ = a[(v >> 18) & 63];
        *out++ = a[(v >> 12) & 63];
        *out++ = i + 1 < n ? a[(v >> 6) & 63] : '=';
        *out++ = i + 2 < n ? a[v & 63] : '=';
    }
    *out = '\0';
}

int main(void) {
    lab_banner();
    if (!lab_require_lab_network()) return 3;

    char host[sizeof(S_HOST)], uri[sizeof(S_URI)], ua[sizeof(S_UA)], id[sizeof(S_ID)], fmt[sizeof(S_FMT)], head[sizeof(S_HEAD)];
    LAB_DEC(host, S_HOST);
    LAB_DEC(uri, S_URI);
    LAB_DEC(ua, S_UA);
    LAB_DEC(id, S_ID);
    LAB_DEC(fmt, S_FMT);
    LAB_DEC(head, S_HEAD);

    for (int seq = 1; seq <= 3; ++seq) {
        char plain[128], body[200], req[600];
        snprintf(plain, sizeof(plain), fmt, id, seq);
        size_t n = strlen(plain);
        for (size_t i = 0; i < n; ++i) plain[i] = (char)(plain[i] ^ PARAM_BODYKEY);
        b64((const unsigned char *)plain, n, body);
        int len = snprintf(req, sizeof(req), head, uri, host, ua, (unsigned int)strlen(body), body);
        long got = lab_send_to_lab(host, req, (size_t)len);
        printf("request %d: %s\n", seq, got < 0 ? "no connection" : "sent");
        fflush(stdout);
        if (seq < 3) lab_sleep_ms(PARAM_INTERVAL_MS);
    }
    return 0;
}
