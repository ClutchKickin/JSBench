#include "kaslr_decmpfs.h"
#include "sptm_compat_c.h"
#include <stdlib.h>
#include <string.h>

static kaslr_decmpfs_result_t *g_decmpfs_result = NULL;
static char g_decmpfs_summary[1024] = "not-run";

const char *b27_decmpfs_leak(void) {
    if (g_decmpfs_result == NULL) {
        g_decmpfs_result = (kaslr_decmpfs_result_t *)calloc(1, sizeof(kaslr_decmpfs_result_t));
    }
    if (g_decmpfs_result == NULL) {
        return "alloc-failed";
    }
    memset(g_decmpfs_result, 0, sizeof(kaslr_decmpfs_result_t));
    kaslr_decmpfs_reset_abort();
    kaslr_decmpfs_probe(g_decmpfs_result);
    snprintf(g_decmpfs_summary, sizeof(g_decmpfs_summary),
             "scanned=%d compressed=%d readable=%d leaks=%d volatile=%d defeated=%d slide=0x%llx base=0x%llx best=%s(%d)",
             g_decmpfs_result->files_scanned,
             g_decmpfs_result->compressed_found,
             g_decmpfs_result->readable_compressed,
             g_decmpfs_result->leak_count,
             g_decmpfs_result->volatile_count,
             (int)g_decmpfs_result->kaslr_defeated,
             (unsigned long long)g_decmpfs_result->kernel_slide,
             (unsigned long long)g_decmpfs_result->kernel_base,
             g_decmpfs_result->best_file,
             g_decmpfs_result->best_file_leaks);
    return g_decmpfs_summary;
}

const char *b27_decmpfs_log(void) {
    return g_decmpfs_result ? g_decmpfs_result->logbuf : "";
}
