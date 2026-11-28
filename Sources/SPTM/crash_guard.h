#ifndef CRASH_GUARD_H
#define CRASH_GUARD_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool     completed;
    bool     timed_out;
    bool     crashed;
    int      signal_caught;
    double   elapsed_ms;
} guard_result_t;

// Run block with timeout + signal protection.
// If block takes > timeout_ms or hits SIGSEGV/SIGBUS/SIGABRT, aborts safely.
// Returns result describing what happened.
guard_result_t guarded_run(const char *label, uint32_t timeout_ms,
                           bool (^block)(void));

// Install global SIGUSR1 handler (so kqueue EVFILT_PROC self-signal doesn't kill us)
void crash_guard_init(void);

// Print summary of all guarded runs this session
void crash_guard_summary(void);

#endif /* CRASH_GUARD_H */
