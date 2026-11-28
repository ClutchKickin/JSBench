#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>

#include "kqueue_leak.h"
#include "mach_exception_leak.h"
#include "procinfo_leak.h"
#include "iosurface_race.h"
#include "sptm_compat.h"

static kqueue_leak_result_t *g_kqueue_result = NULL;
static mach_exc_kaslr_result_t *g_mach_result = NULL;
static char g_procinfo_summary[1024] = "not-run";
static char g_kqueue_summary[1024] = "not-run";
static char g_mach_summary[1024] = "not-run";
static char g_iosurface_summary[1024] = "not-run";

const char *b27_kqueue_leak(void) {
    if (g_kqueue_result == NULL) {
        g_kqueue_result = (kqueue_leak_result_t *)calloc(1, sizeof(kqueue_leak_result_t));
    }
    if (g_kqueue_result == NULL) return "alloc-failed";
    memset(g_kqueue_result, 0, sizeof(kqueue_leak_result_t));
    uint64_t slide = kaslr_probe_kqueue(g_kqueue_result);
    snprintf(g_kqueue_summary, sizeof(g_kqueue_summary),
             "kqueue slide=0x%llx base=0x%llx ptr=0x%llx defeated=%d src=%s probes=%d data=%d",
             (unsigned long long)slide,
             (unsigned long long)g_kqueue_result->kernel_base,
             (unsigned long long)g_kqueue_result->leaked_ptr,
             (int)g_kqueue_result->kaslr_defeated,
             g_kqueue_result->source,
             g_kqueue_result->probes_tried,
             g_kqueue_result->probes_with_data);
    return g_kqueue_summary;
}

const char *b27_mach_exception_leak(void) {
    if (g_mach_result == NULL) {
        g_mach_result = (mach_exc_kaslr_result_t *)calloc(1, sizeof(mach_exc_kaslr_result_t));
    }
    if (g_mach_result == NULL) return "alloc-failed";
    memset(g_mach_result, 0, sizeof(mach_exc_kaslr_result_t));
    bool ok = kaslr_probe_mach_exception(g_mach_result);
    snprintf(g_mach_summary, sizeof(g_mach_summary),
             "mach slide=0x%llx base=0x%llx ptr=0x%llx success=%d src=%s probes=%d failed=%d",
             (unsigned long long)g_mach_result->kernel_slide,
             (unsigned long long)g_mach_result->kernel_base,
             (unsigned long long)g_mach_result->leaked_ptr,
             (int)ok,
             g_mach_result->source,
             g_mach_result->probes_run,
             g_mach_result->probes_failed);
    return g_mach_summary;
}

const char *b27_procinfo_leak(void) {
    static procinfo_leak_result_t *result = NULL;
    if (result == NULL) {
        result = (procinfo_leak_result_t *)calloc(1, sizeof(procinfo_leak_result_t));
    }
    if (result == NULL) return "alloc-failed";
    memset(result, 0, sizeof(procinfo_leak_result_t));
    uint64_t slide = kaslr_probe_procinfo(result);
    snprintf(g_procinfo_summary, sizeof(g_procinfo_summary),
             "procinfo slide=0x%llx base=0x%llx ptr=0x%llx defeated=%d src=%s probes=%d data=%d",
             (unsigned long long)slide,
             (unsigned long long)result->kernel_base,
             (unsigned long long)result->leaked_ptr,
             (int)result->kaslr_defeated,
             result->source,
             result->probes_tried,
             result->probes_with_data);
    return g_procinfo_summary;
}

const char *b27_iosurface_race(int mode) {
    static iosurface_race_result_t *result = NULL;
    if (result == NULL) {
        result = (iosurface_race_result_t *)calloc(1, sizeof(iosurface_race_result_t));
    }
    if (result == NULL) return "alloc-failed";
    memset(result, 0, sizeof(iosurface_race_result_t));
    iosurface_race_probe((race_mode_t)mode, result);
    snprintf(g_iosurface_summary, sizeof(g_iosurface_summary),
             "race detected=%d uaf=%d doublefree=%d inconsistency=%d survived=%d iterations=%d anomalies=%d nulls=%d mismatches=%d elapsed=%llums",
             (int)result->race_detected,
             (int)result->uaf_detected,
             (int)result->double_free_detected,
             (int)result->inconsistency_detected,
             (int)result->crash_survived,
             result->iterations_run,
             result->anomalies,
             result->null_surfaces,
             result->property_mismatches,
             (unsigned long long)result->elapsed_ms);
    return g_iosurface_summary;
}
