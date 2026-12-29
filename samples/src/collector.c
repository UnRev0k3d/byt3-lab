/* Registry + file activity simulator. Writes only under HKCU\Software\Byt3Lab
 * and inside a new temp folder. No autostart of any kind. */
#include "common.h"
#include "params.h"

#define FOLDER_PREFIX "byt3lab_w_"

int main(int argc, char **argv) {
    lab_banner();
    char value[sizeof(S_VALUE)], fname[sizeof(S_FILE)], cfg[sizeof(S_CFG)];
    LAB_DEC(value, S_VALUE);
    LAB_DEC(fname, S_FILE);
    const char *names[1] = { fname };

    if (argc > 1 && strcmp(argv[1], "--cleanup") == 0) {
        lab_cleanup(FOLDER_PREFIX, names, 1);
#ifdef _WIN32
        lab_reg_cleanup();
#endif
        return 0;
    }

    LAB_DEC(cfg, S_CFG);
    size_t n = strlen(cfg);
    unsigned char blob[sizeof(S_CFG)];
    for (size_t i = 0; i < n; ++i) blob[i] = (unsigned char)(cfg[i] ^ PARAM_CFGKEY);

#ifdef _WIN32
    lab_reg_set(value, REG_BINARY, blob, (DWORD)n);
#else
    printf("(registry step is Windows only)\n");
#endif
    char dir[512], path[640];
    if (!lab_tmpdir(dir, sizeof(dir), FOLDER_PREFIX)) return 1;
    snprintf(path, sizeof(path), "%s/%s", dir, fname);
    lab_write_file(path, blob, n);
    puts("done. use --cleanup to remove what was created.");
    return 0;
}
