#include "common.h"
#include "params.h"

static uint32_t fold_checksum(const unsigned char *buf, size_t len) {
    uint32_t acc = 0x1337C0DEu;
    for (size_t i = 0; i < len; ++i) acc = (acc * 33u) ^ (uint32_t)buf[i];
    return acc;
}

static void decode_tag(char *out, size_t len) {
    volatile unsigned char k[4] = { PARAM_K0, PARAM_K1, PARAM_K2, PARAM_K3 };
    for (size_t i = 0; i < len; ++i) out[i] = (char)(k_blob[i] ^ k[i & 3u]);
    out[len] = '\0';
}

int main(int argc, char **argv) {
    char decoded[64];
    lab_banner();
    decode_tag(decoded, sizeof(k_blob));
    uint32_t cs = fold_checksum((const unsigned char *)decoded, sizeof(k_blob));
    if (argc > 1 && strcmp(argv[1], "--verify-sum") == 0) {
        printf("lvl1_checksum=0x%08x\n", cs);
        return 0;
    }
    printf("lvl1 ready (bytes=%u)\n", (unsigned int)sizeof(k_blob));
    return 0;
}
