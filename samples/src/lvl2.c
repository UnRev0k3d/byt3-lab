#include "common.h"
#include "params.h"

static void rc4_crypt(const unsigned char *key, size_t klen,
                      const unsigned char *in, unsigned char *out, size_t len) {
    unsigned char s[256];
    for (int i = 0; i < 256; ++i) s[i] = (unsigned char)i;
    unsigned int j = 0;
    for (int i = 0; i < 256; ++i) {
        j = (j + s[i] + key[i % klen]) & 0xFFu;
        unsigned char tmp = s[i]; s[i] = s[j]; s[j] = tmp;
    }
    unsigned int i = 0;
    j = 0;
    for (size_t n = 0; n < len; ++n) {
        i = (i + 1u) & 0xFFu;
        j = (j + s[i]) & 0xFFu;
        unsigned char tmp = s[i]; s[i] = s[j]; s[j] = tmp;
        out[n] = in[n] ^ s[(s[i] + s[j]) & 0xFFu];
    }
}

/* Base64 with a non-standard alphabet (the alphabet is in .rdata). */
static size_t b64_custom_decode(const char *in, unsigned char *out, size_t cap) {
    uint32_t acc = 0;
    int bits = 0;
    size_t n = 0;
    for (; *in && *in != '='; ++in) {
        const char *p = strchr(custom_alpha, *in);
        if (!p) break;
        acc = (acc << 6) | (uint32_t)(p - custom_alpha);
        bits += 6;
        if (bits >= 8 && n < cap) {
            bits -= 8;
            out[n++] = (unsigned char)(acc >> bits);
        }
    }
    return n;
}

static uint32_t fnv1a(const unsigned char *data, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; ++i) { h ^= data[i]; h *= 16777619u; }
    return h;
}

int main(void) {
    lab_banner();
    /* Stack string: the key is built byte by byte, so strings does not show it. */
    volatile unsigned char key[PARAM_KEYLEN];
    PARAM_KEY_INIT
    unsigned char kbuf[PARAM_KEYLEN];
    for (size_t i = 0; i < sizeof(kbuf); ++i) kbuf[i] = key[i];

    unsigned char plain[sizeof(enc_cfg) + 1];
    rc4_crypt(kbuf, sizeof(kbuf), enc_cfg, plain, sizeof(enc_cfg));
    plain[sizeof(enc_cfg)] = '\0';

    unsigned char path[96];
    size_t plen = b64_custom_decode(enc_path, path, sizeof(path));

    uint32_t digest = fnv1a(plain, sizeof(enc_cfg));
    uint32_t pdigest = fnv1a(path, plen);
    /* Wipe the decoded data, as real implants often do. */
    volatile unsigned char *w = plain;
    for (size_t i = 0; i < sizeof(plain); ++i) w[i] = 0;
    w = path;
    for (size_t i = 0; i < sizeof(path); ++i) w[i] = 0;

    printf("lvl2_cfg_digest=0x%08x path_digest=0x%08x\n", digest, pdigest);
    return 0;
}
