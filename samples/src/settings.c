/* An ORDINARY program: saves user-interface settings. */
#include "common.h"
#include "params.h"

#define FOLDER_PREFIX "byt3lab_w_"

int main(int argc, char **argv) {
    lab_banner();
    const char *names[1] = { P_FILE };
    if (argc > 1 && strcmp(argv[1], "--cleanup") == 0) {
        lab_cleanup(FOLDER_PREFIX, names, 1);
#ifdef _WIN32
        lab_reg_cleanup();
#endif
        return 0;
    }
    static const char settings[] = P_SETTINGS;
#ifdef _WIN32
    lab_reg_set(P_VALUE, REG_SZ, settings, (DWORD)sizeof(settings));
#else
    printf("(registry step is Windows only)\n");
#endif
    char dir[512], path[640];
    if (!lab_tmpdir(dir, sizeof(dir), FOLDER_PREFIX)) return 1;
    snprintf(path, sizeof(path), "%s/%s", dir, P_FILE);
    lab_write_file(path, settings, sizeof(settings) - 1);
    printf("Settings saved: %s\n", path);
    puts("use --cleanup to remove them.");
    return 0;
}
