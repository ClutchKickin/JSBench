#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>

#include "iosurface_uaf.h"
#include "iosurface_notify_uaf.h"
#include "sptm_compat.h"

static iosurface_uaf_result_t *g_uaf_result = NULL;
static notify_uaf_result_t *g_notify_result = NULL;
static char g_uaf_summary[1024] = "not-run";
static char g_notify_summary[1024] = "not-run";

const char *b27_iosurface_uaf(void) {
    if (g_uaf_result == NULL) {
        g_uaf_result = (iosurface_uaf_result_t *)calloc(1, sizeof(iosurface_uaf_result_t));
    }
    if (g_uaf_result == NULL) return "alloc-failed";
    memset(g_uaf_result, 0, sizeof(iosurface_uaf_result_t));
    iosurface_uaf_run(g_uaf_result);
    snprintf(g_uaf_summary, sizeof(g_uaf_summary),
             "uaf completed=%d success=%d dangling=%d sid=0x%x iters=%d idreuse=%d spray=%d hits=%d realloc=%d rb_val=0x%llx rb_off=%d kread=%d kwrite=%d total=%llums",
             (int)g_uaf_result->completed,
             (int)g_uaf_result->success,
             (int)g_uaf_result->dangling_found,
             g_uaf_result->dangling_surface_id,
             g_uaf_result->race_iterations,
             g_uaf_result->id_reuse_count,
             g_uaf_result->spray_count,
             g_uaf_result->spray_hits,
             (int)g_uaf_result->realloc_confirmed,
             (unsigned long long)g_uaf_result->readback_value,
             g_uaf_result->readback_offset,
             (int)g_uaf_result->kread_ok,
             (int)g_uaf_result->kwrite_ok,
             (unsigned long long)g_uaf_result->total_ms);
    return g_uaf_summary;
}

const char *b27_iosurface_notify_uaf(void) {
    if (g_notify_result == NULL) {
        g_notify_result = (notify_uaf_result_t *)calloc(1, sizeof(notify_uaf_result_t));
    }
    if (g_notify_result == NULL) return "alloc-failed";
    memset(g_notify_result, 0, sizeof(notify_uaf_result_t));
    notify_uaf_run(g_notify_result);
    snprintf(g_notify_summary, sizeof(g_notify_summary),
             "notify completed=%d success=%d attempts=%d rok=%d rfail=%d after_close=%d uaf=%d leaked=%d kread=%d kwrite=%d elapsed=%llums",
             (int)g_notify_result->completed,
             (int)g_notify_result->success,
             g_notify_result->attempts,
             g_notify_result->register_ok,
             g_notify_result->register_fail,
             g_notify_result->register_after_close,
             (int)g_notify_result->uaf_confirmed,
             g_notify_result->leaked_count,
             (int)g_notify_result->kread_ok,
             (int)g_notify_result->kwrite_ok,
             (unsigned long long)g_notify_result->elapsed_ms);
    return g_notify_summary;
}

const char *b27_iosurface_uaf_log(void) {
    return g_uaf_result ? g_uaf_result->logbuf : "";
}

const char *b27_iosurface_notify_log(void) {
    return g_notify_result ? g_notify_result->logbuf : "";
}
