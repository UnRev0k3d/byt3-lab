/* Two-stage dropper simulator: decodes an embedded program into its own new
 * temp folder and starts it. No autostart, no injection. */
#include "common.h"
#include "params.h"

#ifndef _WIN32
#include <sys/wait.h>
#endif

#define FOLDER_PREFIX "byt3lab_w_"

static const unsigned char *load_payload(size_t *len) {
#ifdef _WIN32
    HRSRC r = FindResourceA(NULL, MAKEINTRESOURCEA(PARAM_RESID), (LPCSTR)RT_RCDATA);
    if (!r) return NULL;
    HGLOBAL g = LoadResource(NULL, r);
    *len = SizeofResource(NULL, r);
    return g ? (const unsigned char *)LockResource(g) : NULL;
#else
    *len = sizeof(k_payload);
    return k_payload;
#endif
}

int main(int argc, char **argv) {
    lab_banner();
    char exe[sizeof(S_EXE)], note[sizeof(S_NOTE)];
    LAB_DEC(exe, S_EXE);
    LAB_DEC(note, S_NOTE);
    const char *names[2] = { exe, note };

    if (argc > 1 && strcmp(argv[1], "--cleanup") == 0) {
        lab_cleanup(FOLDER_PREFIX, names, 2);
        return 0;
    }

    size_t n = 0;
    const unsigned char *enc = load_payload(&n);
    if (!enc || !n) return 1;
    unsigned char *plain = (unsigned char *)malloc(n);
    if (!plain) return 1;
    volatile unsigned char key = PARAM_DROPKEY;
    for (size_t i = 0; i < n; ++i) plain[i] = (unsigned char)(enc[i] ^ (unsigned char)(key + i));

    char dir[512], path[700];
    if (!lab_tmpdir(dir, sizeof(dir), FOLDER_PREFIX)) return 1;
#ifdef _WIN32
    snprintf(path, sizeof(path), "%s\\%s", dir, exe);
#else
    snprintf(path, sizeof(path), "%s/%s", dir, exe);
#endif
    int ok = lab_write_file(path, plain, n);
    free(plain);
    if (!ok) return 1;

#ifdef _WIN32
    char cmd[720];
    snprintf(cmd, sizeof(cmd), "\"%s\"", path);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    if (CreateProcessA(path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
#else
    chmod(path, 0700);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        execl(path, path, (char *)NULL);
        _exit(127);
    }
    if (pid > 0) waitpid(pid, NULL, 0);
#endif
    puts("done. use --cleanup to remove what was created.");
    return 0;
}
