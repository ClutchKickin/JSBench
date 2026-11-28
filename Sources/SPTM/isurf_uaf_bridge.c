// isurf_uaf_bridge.c — wraps the companion project's entry_isurf_uaf.m (mode 407)
// for the JSBench console. Logs go BOTH to a returned buffer and to
// $HOME/Documents/uaf_run.log (POSIX write + fsync per line) so the run's
// progress survives the kernel panic this race is expected to produce.
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>

extern void (*g_log_cb)(const char *s);
extern int nj_entry_isurf_uaf(void);

static char g_buf[32768];
static size_t g_len = 0;
static int g_fd = -1;

static void cap(const char *s) {
    size_t n = s ? strlen(s) : 0;
    if (g_len + n > sizeof g_buf - 2) n = sizeof g_buf - 2 - g_len;
    if (n) { memcpy(g_buf + g_len, s, n); g_len += n; g_buf[g_len] = 0; }
    if (g_fd >= 0 && s) {
        ssize_t w = write(g_fd, s, strlen(s));
        (void)w;
        fsync(g_fd);
    }
}

const char *b27_isurf_uaf_run(void) {
    g_len = 0; g_buf[0] = 0;
    const char *home = getenv("HOME");
    if (!home || !home[0]) home = "/var/mobile";
    char path[512];
    snprintf(path, sizeof path, "%s/Documents/uaf_run.log", home);
    g_fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    g_log_cb = cap;
    cap("[bridge] run start, log at Documents/uaf_run.log\n");
    int rc = nj_entry_isurf_uaf();
    g_log_cb = 0;
    if (g_fd >= 0) { close(g_fd); g_fd = -1; }
    char tail[128];
    snprintf(tail, sizeof tail, "\n[bridge] nj_entry_isurf_uaf rc=%d\n", rc);
    cap(tail);
    return g_buf;
}

const char *b27_isurf_uaf_log(void) { return g_buf; }
