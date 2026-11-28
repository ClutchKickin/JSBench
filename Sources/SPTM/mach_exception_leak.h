#ifndef MACH_EXCEPTION_LEAK_H
#define MACH_EXCEPTION_LEAK_H

#include <stdint.h>
#include <stdbool.h>

// Mach Exception + Thread Info KASLR Probe
//
// Strategy: use multiple Mach/BSD interfaces that historically leak
// kernel pointers. On iOS 27.0.1, Apple zeroed mach_port_kobject(),
// but several other interfaces may still return kernel addresses:
//
//   1. Mach exception messages (EXC_BAD_ACCESS code[1] for kernel faults)
//   2. thread_info(THREAD_IDENTIFIER_INFO) — thread_handle field
//   3. proc_pidinfo(PROC_PIDTHREADINFO) — pth_curpri / run_state context
//   4. task_info(TASK_EXTMOD_INFO) — external modification hints
//   5. thread_info(THREAD_EXTENDED_INFO) — pth_run_state context leaks
//   6. processor_set_info — zone/scheduler metadata
//   7. host_info(HOST_VM_INFO64) — zone statistics that leak layout
//   8. Corpse notification (EXC_CORPSE_NOTIFY) — richer crash context
//
// The exception-based probes register an exception handler on a worker
// thread, trigger a controlled fault, and scan all returned fields for
// kernel-range pointers (0xFFFFFFF0xxxxxxxx).
//
// The info-based probes call system APIs and scan returned structs.
//
// All probes are non-destructive (no panics). Exception faults target
// unmapped userland pages so the kernel simply delivers the message.

#define MEXC_LOG_SIZE  8192

typedef struct {
    bool     success;
    uint64_t kernel_slide;
    uint64_t kernel_base;
    uint64_t leaked_ptr;
    char     source[64];

    int      probes_run;
    int      probes_failed;

    int      logbuf_len;
    char     logbuf[MEXC_LOG_SIZE];
} mach_exc_kaslr_result_t;

// Run all Mach exception / thread-info KASLR probes.
// Returns true if kernel slide was determined.
bool kaslr_probe_mach_exception(mach_exc_kaslr_result_t *result);

#endif
