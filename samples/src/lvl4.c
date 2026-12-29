/* File-transform simulator. Creates a brand-new temp folder and only touches
 * the dummy files it writes there. Never accepts a path. --cleanup removes them. */
#include "common.h"
#include "params.h"

static const char *const k_created[] = {
    "doc_01.txt", "doc_01.b3tx", "ledger_02.txt", "ledger_02.b3tx",
    "vault_03.b3tx", "TRAINING_NOTE.txt",
};

static void derive_file_key(const uint8_t nonce[8], uint8_t out_key[16]) {
    for (int i = 0; i < 16; ++i)
        out_key[i] = (uint8_t)(((k_master_salt[i] ^ nonce[i & 7]) + (uint8_t)(i * 17u)) & 0xFFu);
}

static void rc4_stream(const uint8_t *key, size_t klen, const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t s[256];
    for (int i = 0; i < 256; ++i) s[i] = (uint8_t)i;
    unsigned int j = 0;
    for (int i = 0; i < 256; ++i) {
        j = (j + s[i] + key[i % klen]) & 0xFFu;
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
    }
    unsigned int i = 0;
    j = 0;
    for (size_t n = 0; n < len; ++n) {
        i = (i + 1u) & 0xFFu;
        j = (j + s[i]) & 0xFFu;
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
        out[n] = in[n] ^ s[(s[i] + s[j]) & 0xFFu];
    }
}

static void fill_nonce(uint8_t nonce[8], uint32_t idx) {
#ifndef _WIN32
    FILE *ur = fopen("/dev/urandom", "rb");
    if (ur) {
        size_t got = fread(nonce, 1, 8, ur);
        fclose(ur);
        if (got == 8) return;
    }
    uint32_t seed = (uint32_t)time(NULL) ^ (idx * 0x9E3779B9u);
#else
    uint32_t seed = (uint32_t)GetTickCount() ^ (idx * 0x9E3779B9u);
#endif
    for (int i = 0; i < 8; ++i) {
        seed = seed * 1664525u + 1013904223u;
        nonce[i] = (uint8_t)(seed >> 24);
    }
}

/* B3TX container: "B3TX" | u16 version | u16 flags | nonce[8] | u32 size | RC4 data */
static int write_b3tx(const char *path, const uint8_t *plain, size_t len, uint32_t idx) {
    uint8_t buf[20 + 256];
    if (len > 256) return 0;
    uint8_t fkey[16];
    memcpy(buf, "B3TX", 4);
    buf[4] = 1; buf[5] = 0; buf[6] = 1; buf[7] = 0;
    fill_nonce(buf + 8, idx);
    for (int i = 0; i < 4; ++i) buf[16 + i] = (uint8_t)((len >> (8 * i)) & 0xFFu);
    derive_file_key(buf + 8, fkey);
    rc4_stream(fkey, sizeof(fkey), plain, buf + 20, len);
    return lab_write_file(path, buf, 20 + len);
}

/* Write a dummy document, read it back, encrypt it, delete the original. */
static int transform_dummy_file(const char *dir, const char *stem, const char *text, uint32_t idx) {
    char plain_path[640], enc_path[640];
    uint8_t in_buf[256];
    size_t len = strlen(text);
    snprintf(plain_path, sizeof(plain_path), "%s/%s.txt", dir, stem);
    snprintf(enc_path, sizeof(enc_path), "%s/%s.b3tx", dir, stem);
    if (len > sizeof(in_buf) || !lab_write_file(plain_path, text, len)) return 0;
    FILE *rf = fopen(plain_path, "rb");
    if (!rf) return 0;
    size_t r = fread(in_buf, 1, len, rf);
    fclose(rf);
    if (r != len || !write_b3tx(enc_path, in_buf, len, idx)) return 0;
    remove(plain_path);
    return 1;
}

int main(int argc, char **argv) {
    lab_banner();
    if (argc > 1 && strcmp(argv[1], "--cleanup") == 0) {
        lab_cleanup("byt3lab_sim_", k_created, sizeof(k_created) / sizeof(k_created[0]));
        return 0;
    }
    if (argc < 2 || strcmp(argv[1], "--simulate") != 0) {
        puts("lvl4: run with --simulate (new temp folder, dummy files only), then --cleanup.");
        return 0;
    }
    char dir[512], path[640];
    if (!lab_tmpdir(dir, sizeof(dir), "byt3lab_sim_")) { puts("mkdir failed"); return 1; }

    transform_dummy_file(dir, "doc_01", "BYT3LAB DUMMY REPORT 01\nQuarter: Q4\nValue: 1024\n", 1);
    transform_dummy_file(dir, "ledger_02", "BYT3LAB DUMMY LEDGER 02\nAccount: LAB-009\nBalance: 4096\n", 2);

    /* An "older" victim file: it only ever reaches the disk already encrypted. */
    uint8_t doc3[sizeof(k_vault3_masked)];
    for (size_t i = 0; i < sizeof(doc3); ++i) doc3[i] = (uint8_t)(k_vault3_masked[i] ^ PARAM_MASK);
    snprintf(path, sizeof(path), "%s/vault_03.b3tx", dir);
    write_b3tx(path, doc3, sizeof(doc3), 3);

    static const char note[] =
        "byt3-lab training sample: dummy files were turned into .b3tx containers in this folder.\n"
        "Reverse the header, key derivation and stream cipher, then decrypt vault_03.b3tx.\n";
    snprintf(path, sizeof(path), "%s/TRAINING_NOTE.txt", dir);
    lab_write_file(path, note, sizeof(note) - 1);

    printf("SIMULATION_DIR=%s\n", dir);
    return 0;
}
