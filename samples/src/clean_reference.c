/* Known-clean reference program for testing detection rules. It shares many
 * harmless traits with the samples (debugger check, registry, temp file,
 * GetProcAddress) so that weak rules show false positives. */
#include "common.h"

#define FOLDER_PREFIX "byt3lab_w_"

int main(int argc, char **argv) {
    lab_banner();
    const char *names[1] = { "sysinfo.log" };
    if (argc > 1 && strcmp(argv[1], "--cleanup") == 0) {
        lab_cleanup(FOLDER_PREFIX, names, 1);
#ifdef _WIN32
        lab_reg_cleanup();
#endif
        return 0;
    }
    char report[256];
#ifdef _WIN32
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    void *p = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetTickCount64");
    snprintf(report, sizeof(report), "cpus=%lu page=%lu tick64=%s debugger=%d\n",
             (unsigned long)si.dwNumberOfProcessors, (unsigned long)si.dwPageSize,
             p ? "yes" : "no", IsDebuggerPresent() ? 1 : 0);
    lab_reg_set("LastRun", REG_SZ, "ok", 3);
#else
    snprintf(report, sizeof(report), "cpus=%ld page=%ld\n", sysconf(_SC_NPROCESSORS_ONLN), sysconf(_SC_PAGESIZE));
#endif
    char dir[512], path[640];
    if (!lab_tmpdir(dir, sizeof(dir), FOLDER_PREFIX)) return 1;
    snprintf(path, sizeof(path), "%s/sysinfo.log", dir);
    lab_write_file(path, report, strlen(report));
    fputs(report, stdout);
    puts("Usage: clean_reference [--cleanup]");
    return 0;
}
