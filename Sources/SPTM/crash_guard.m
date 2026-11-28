#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <signal.h>
#import <setjmp.h>
#import <pthread.h>
#import <mach/mach_time.h>
#include "crash_guard.h"
#include "sptm_compat.h"

#pragma mark - Stats

static int g_total_runs    = 0;
static int g_total_pass    = 0;
static int g_total_timeout = 0;
static int g_total_crash   = 0;

#pragma mark - Thread-local sigjmp for signal recovery

static _Thread_local sigjmp_buf  tl_jmpbuf;
static _Thread_local volatile bool tl_guard_active = false;

static void guard_signal_handler(int sig) {
    if (tl_guard_active) {
        tl_guard_active = false;
        siglongjmp(tl_jmpbuf, sig);
    }
    // Not inside a guarded block — re-raise with default
    signal(sig, SIG_DFL);
    raise(sig);
}

static void sigusr1_noop(int sig __unused) {
    // Intentionally empty — absorb SIGUSR1 from EVFILT_PROC self-signal
}

void crash_guard_init(void) {
    // SIGUSR1 handler so kqueue_leak's kill(getpid(), SIGUSR1) doesn't terminate us
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigusr1_noop;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &sa, NULL);

    SPTM_LOG("[GUARD] crash_guard_init: SIGUSR1 handler installed");
}

void crash_guard_summary(void) {
    SPTM_LOG("[GUARD] ═══ Summary: %d runs | %d pass | %d timeout | %d crash ═══",
             g_total_runs, g_total_pass, g_total_timeout, g_total_crash);
}

#pragma mark - Guarded Execution

static double time_ms(void) {
    return (double)clock_gettime_nsec_np(CLOCK_MONOTONIC) / 1e6;
}

guard_result_t guarded_run(const char *label, uint32_t timeout_ms,
                           bool (^block)(void)) {
    guard_result_t result = {0};
    double t0 = time_ms();

    g_total_runs++;

    // Install per-call signal handlers (SIGSEGV, SIGBUS, SIGABRT)
    struct sigaction sa_new, sa_old_segv, sa_old_bus, sa_old_abrt;
    memset(&sa_new, 0, sizeof(sa_new));
    sa_new.sa_handler = guard_signal_handler;
    sigemptyset(&sa_new.sa_mask);
    sa_new.sa_flags = 0;  // no SA_RESTART so blocking calls abort

    sigaction(SIGSEGV, &sa_new, &sa_old_segv);
    sigaction(SIGBUS,  &sa_new, &sa_old_bus);
    sigaction(SIGABRT, &sa_new, &sa_old_abrt);

    // Set up longjmp point
    int sig = sigsetjmp(tl_jmpbuf, 1);
    if (sig != 0) {
        // Jumped back from signal handler
        result.crashed = true;
        result.signal_caught = sig;
        result.elapsed_ms = time_ms() - t0;

        sigaction(SIGSEGV, &sa_old_segv, NULL);
        sigaction(SIGBUS,  &sa_old_bus, NULL);
        sigaction(SIGABRT, &sa_old_abrt, NULL);

        g_total_crash++;
        SPTM_LOG("[GUARD] %s: CAUGHT signal %d — recovered (%.0f ms)",
                 label, sig, result.elapsed_ms);
        return result;
    }

    // Run the block on a dispatch queue with timeout
    __block bool block_result = false;
    __block bool block_finished = false;

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    dispatch_queue_t queue = dispatch_queue_create("guard.probe", DISPATCH_QUEUE_SERIAL);

    dispatch_async(queue, ^{
        tl_guard_active = true;

        // Re-install signal handlers on this thread (thread-local jmpbuf)
        struct sigaction sa_thread;
        memset(&sa_thread, 0, sizeof(sa_thread));
        sa_thread.sa_handler = guard_signal_handler;
        sigemptyset(&sa_thread.sa_mask);
        sa_thread.sa_flags = 0;
        sigaction(SIGSEGV, &sa_thread, NULL);
        sigaction(SIGBUS,  &sa_thread, NULL);
        sigaction(SIGABRT, &sa_thread, NULL);

        int thread_sig = sigsetjmp(tl_jmpbuf, 1);
        if (thread_sig != 0) {
            tl_guard_active = false;
            block_finished = true;
            dispatch_semaphore_signal(sem);
            return;
        }

        block_result = block();
        tl_guard_active = false;
        block_finished = true;
        dispatch_semaphore_signal(sem);
    });

    long wait_result = dispatch_semaphore_wait(sem,
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)timeout_ms * NSEC_PER_MSEC));

    // Restore original handlers on calling thread
    sigaction(SIGSEGV, &sa_old_segv, NULL);
    sigaction(SIGBUS,  &sa_old_bus, NULL);
    sigaction(SIGABRT, &sa_old_abrt, NULL);

    result.elapsed_ms = time_ms() - t0;

    if (wait_result != 0) {
        // Timeout
        result.timed_out = true;
        g_total_timeout++;
        SPTM_LOG("[GUARD] %s: TIMEOUT after %u ms — killed (%.0f ms actual)",
                 label, timeout_ms, result.elapsed_ms);
        return result;
    }

    if (!block_finished) {
        result.crashed = true;
        g_total_crash++;
        SPTM_LOG("[GUARD] %s: block did not finish — possible crash (%.0f ms)",
                 label, result.elapsed_ms);
        return result;
    }

    result.completed = true;
    g_total_pass++;
    SPTM_LOG("[GUARD] %s: OK result=%d (%.0f ms)",
             label, block_result, result.elapsed_ms);
    return result;
}
