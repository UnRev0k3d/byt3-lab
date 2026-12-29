/* Harmless second program. Writes one text file, and only if it really is
 * inside a drop folder made by the first stage. */
#include "common.h"
#include "params.h"

int main(void) {
    char self[600];
    lab_banner();
#ifdef _WIN32
    DWORD len = GetModuleFileNameA(NULL, self, sizeof(self));
    if (!len || len >= sizeof(self)) return 1;
    char *slash = strrchr(self, '\\');
#else
    ssize_t len = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (len <= 0) return 1;
    self[len] = '\0';
    char *slash = strrchr(self, '/');
#endif
    if (!slash) return 1;
    *slash = '\0';
#ifdef _WIN32
    char *parent = strrchr(self, '\\');
#else
    char *parent = strrchr(self, '/');
#endif
    if (!parent || strncmp(parent + 1, "byt3lab_w_", 10) != 0) {
        puts("stage2: not inside its drop folder, nothing written.");
        return 0;
    }
    char name[sizeof(S_NOTE)], token[sizeof(S_TOKEN)], path[800];
    LAB_DEC(name, S_NOTE);
    LAB_DEC(token, S_TOKEN);
    snprintf(path, sizeof(path), "%s/%s", self, name);
    lab_write_file(path, token, strlen(token));
    puts("stage2: done.");
    return 0;
}
