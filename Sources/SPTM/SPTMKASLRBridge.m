#include "kaslr_timing_oracle.h"
#include "crash_guard.h"
#include "sptm_compat.h"
#include <stdlib.h>
#include <string.h>

static timing_oracle_result_t *g_timing_result = NULL;
static char g_timing_summary[1024] = "not-run";

uint64_t b27_kaslr_timing(void) {
    if (g_timing_result == NULL) {
        g_timing_result = (timing_oracle_result_t *)calloc(1, sizeof(timing_oracle_result_t));
    }
    if (g_timing_result == NULL) {
        snprintf(g_timing_summary, sizeof(g_timing_summary), "alloc-failed");
        return 0;
    }
    memset(g_timing_result, 0, sizeof(timing_oracle_result_t));
    crash_guard_init();
    uint64_t slide = kaslr_probe_timing_oracle(g_timing_result);
    snprintf(g_timing_summary, sizeof(g_timing_summary),
             "slide=0x%llx base=0x%llx z=%.2f method=%s candidates=%d outliers=%d defeated=%d",
             (unsigned long long)g_timing_result->kernel_slide,
             (unsigned long long)g_timing_result->kernel_base,
             g_timing_result->best.z_score,
             g_timing_result->method,
             g_timing_result->candidates_tested,
             g_timing_result->outliers_found,
             (int)g_timing_result->kaslr_defeated);
    (void)slide;
    return g_timing_result->kernel_slide;
}

const char *b27_kaslr_timing_text(void) {
    return g_timing_summary;
}

const char *b27_kaslr_timing_log(void) {
    return g_timing_result ? g_timing_result->logbuf : "";
}
