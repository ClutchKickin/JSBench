#ifndef IOSURFACE_RACE_H
#define IOSURFACE_RACE_H

#include <stdint.h>
#include <stdbool.h>
#include <IOSurface/IOSurfaceRef.h>

// CVE-2026-112477 — IOSurface Race Condition
//
// "Improved locking" fix in 27.2 = missing lock around IOSurface
// create/destroy or property set/get operations.
//
// Strategy: hammer concurrent create/release, property set/get,
// and lock/unlock to trigger UAF or double-free.
// If surface properties become inconsistent or process survives
// a race, the bug is live and exploitable.

#define RACE_THREAD_COUNT     4
#define RACE_ITERATIONS       50000
#define RACE_SURFACE_POOL     32
#define RACE_LOG_SIZE         16384

typedef enum {
    RACE_MODE_CREATE_DESTROY = 0,  // concurrent create + release
    RACE_MODE_PROP_SET_GET,        // concurrent set + get properties
    RACE_MODE_LOCK_UNLOCK,         // concurrent lock + unlock
    RACE_MODE_ALL,                 // all three concurrently
} race_mode_t;

typedef struct {
    bool     race_detected;
    bool     uaf_detected;
    bool     double_free_detected;
    bool     inconsistency_detected;
    bool     crash_survived;

    int      iterations_run;
    int      anomalies;
    int      null_surfaces;
    int      property_mismatches;

    uint64_t elapsed_ms;

    int      logbuf_len;
    char     logbuf[RACE_LOG_SIZE];
} iosurface_race_result_t;

// Run the race probe with specified mode.
void iosurface_race_probe(race_mode_t mode, iosurface_race_result_t *result);

// Quick test: just try to create IOSurfaces (check if framework works).
bool iosurface_race_preflight(void);

#endif
