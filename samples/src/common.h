/* Shared helpers for byt3-lab training samples (harmless simulators).
 * Random per-build values come from the generated "params.h".
 */
#ifndef BYT3LAB_COMMON_H
#define BYT3LAB_COMMON_H

#ifndef _WIN32
#define _GNU_SOURCE 1
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h> /* must come before windows.h */
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#endif

/* Plain marker: every training sample can be recognised by it. */
static inline void lab_banner(void) {
    puts("byt3-lab training sample");
    fflush(stdout);
}

/* Rolling XOR string decoder. volatile stops -O2 from folding the plaintext back. */
static inline void lab_dec(char *out, const unsigned char *in, size_t n, unsigned char key) {
    volatile unsigned char k = key;
    for (size_t i = 0; i < n; ++i) out[i] = (char)(in[i] ^ (unsigned char)(k + i * 7u));
}
#define LAB_DEC(dst, src) lab_dec((dst), (src), sizeof(src), PARAM_STRKEY)

static inline void lab_sleep_ms(unsigned int ms) {
#ifdef _WIN32
    Sleep(ms);
#else
    struct timespec ts = { (time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L };
    nanosleep(&ts, NULL);
#endif
}

/* Create a brand-new folder <temp>/<prefix>XXXX. Never reuses an existing one. */
static inline int lab_tmpdir(char *out, size_t cap, const char *prefix) {
#ifdef _WIN32
    char root[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(root), root);
    if (!n || n >= sizeof(root)) return 0;
    for (unsigned int attempt = 0; attempt < 32; ++attempt) {
        unsigned long id = (unsigned long)(GetTickCount() ^ (GetCurrentProcessId() << 16) ^ (attempt * 2654435761u));
        snprintf(out, cap, "%s%s%08lx", root, prefix, id);
        if (CreateDirectoryA(out, NULL)) return 1;
    }
    return 0;
#else
    snprintf(out, cap, "/tmp/%sXXXXXX", prefix);
    return mkdtemp(out) != NULL;
#endif
}

static inline int lab_write_file(const char *path, const void *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    size_t w = fwrite(buf, 1, len, f);
    fclose(f);
    return w == len;
}

/* Delete only the named files inside our own <temp>/<prefix>* folders.
 * No recursion, no paths from the user, links/junctions are skipped. */
static inline void lab_cleanup(const char *prefix, const char *const *names, size_t count) {
    char dir[600], file[900];
#ifdef _WIN32
    char root[MAX_PATH], pattern[600];
    DWORD n = GetTempPathA(sizeof(root), root);
    if (!n || n >= sizeof(root)) return;
    snprintf(pattern, sizeof(pattern), "%s%s*", root, prefix);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        snprintf(dir, sizeof(dir), "%s%s", root, fd.cFileName);
        for (size_t i = 0; i < count; ++i) {
            snprintf(file, sizeof(file), "%s\\%s", dir, names[i]);
            DeleteFileA(file);
        }
        if (RemoveDirectoryA(dir)) printf("removed %s\n", dir);
        else printf("kept (has other files) %s\n", dir);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    DIR *d = opendir("/tmp");
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, prefix, strlen(prefix)) != 0) continue;
        struct stat st;
        snprintf(dir, sizeof(dir), "/tmp/%s", e->d_name);
        if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid()) continue;
        for (size_t i = 0; i < count; ++i) {
            snprintf(file, sizeof(file), "%s/%s", dir, names[i]);
            unlink(file);
        }
        if (rmdir(dir) == 0) printf("removed %s\n", dir);
        else printf("kept (has other files) %s\n", dir);
    }
    closedir(d);
#endif
}

#ifdef _WIN32
/* Registry helpers: the key is fixed to HKCU\Software\Byt3Lab. */
#define LAB_REGKEY "Software\\Byt3Lab"
static inline int lab_reg_set(const char *name, DWORD type, const void *data, DWORD len) {
    HKEY k;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, LAB_REGKEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL) != ERROR_SUCCESS)
        return 0;
    LONG rc = RegSetValueExA(k, name, 0, type, (const BYTE *)data, len);
    RegCloseKey(k);
    return rc == ERROR_SUCCESS;
}
static inline void lab_reg_cleanup(void) {
    if (RegDeleteKeyA(HKEY_CURRENT_USER, LAB_REGKEY) == ERROR_SUCCESS) puts("removed HKCU\\" LAB_REGKEY);
}
#endif

#endif /* BYT3LAB_COMMON_H */
