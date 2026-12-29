/* An ORDINARY program: a small update checker. Plain strings, honest
 * User-Agent, one request, reply ignored. */
#include "net.h"
#include "params.h"

int main(int argc, char **argv) {
    lab_banner();
    if (argc > 1 && strcmp(argv[1], "--cleanup") == 0) {
#ifdef _WIN32
        lab_reg_cleanup();
#endif
        return 0;
    }
    if (!lab_require_lab_network()) return 3;
    static const char request[] =
        "GET " P_URI " HTTP/1.1\r\n"
        "Host: " P_HOST "\r\n"
        "User-Agent: " P_UA "\r\n"
        "Connection: close\r\n\r\n";
    puts(P_NAME ": checking for updates...");
    long got = lab_send_to_lab(P_HOST, request, sizeof(request) - 1);
    printf("update check: %s\n", got < 0 ? "server not reachable" : "server answered");
#ifdef _WIN32
    SYSTEMTIME st;
    GetLocalTime(&st);
    char stamp[32];
    snprintf(stamp, sizeof(stamp), "%04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);
    lab_reg_set("LastUpdateCheck", REG_SZ, stamp, (DWORD)strlen(stamp) + 1);
#endif
    return 0;
}
