#include "primitives.h"
#include <stdio.h>
#include <dispatch/dispatch.h>

kexec_primitives_t g_kexec = { .initialized = false };
exploit_status_cb g_status_cb = NULL;

os_log_t sptm_os_log(void) {
    static os_log_t log;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        log = os_log_create("com.sptm.research", "exploit");
    });
    return log;
}

bool primitives_validate(void) {
    if (!g_kexec.initialized) return false;
    if (!g_kexec.phys_read64)  return false;
    if (!g_kexec.phys_write64) return false;
    if (!g_kexec.kread64)      return false;
    if (!g_kexec.kwrite64)     return false;
    if (!g_kexec.kvtophys)     return false;
    // kcall is OPTIONAL in data-only chain (PTE-based R/W, no PAC bypass)

    uint32_t magic = g_kexec.kread32(g_kexec.kernel_base);
    if (magic != 0xFEEDFACF) {
        status_update("primitives", "kernel base read failed — bad magic", 0);
        return false;
    }

    status_update("primitives", "validated — kernel R/W operational", 100);
    return true;
}
