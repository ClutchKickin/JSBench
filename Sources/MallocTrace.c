#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <execinfo.h>

typedef void (*bench_malloc_logger_t)(uint32_t type, uintptr_t arg1, uintptr_t arg2,
                                      uintptr_t arg3, uintptr_t result, uint32_t num_hot_frames_to_skip);

#define BENCH_TRACE_MAX 40000
#define BENCH_TRACE_FRAMES 6

typedef struct {
    uint32_t type;
    uintptr_t size;
    uintptr_t pointer;
    uintptr_t result;
    uintptr_t frames[BENCH_TRACE_FRAMES];
    uint32_t frame_count;
} bench_trace_entry;

static bench_trace_entry bench_trace_entries[BENCH_TRACE_MAX];
static volatile int bench_trace_count = 0;
static volatile int bench_trace_enabled = 0;
static volatile int bench_trace_logger_active = 0;
static void *bench_trace_slot = NULL;
static bench_malloc_logger_t bench_trace_previous = NULL;

static void bench_trace_logger(uint32_t type, uintptr_t arg1, uintptr_t arg2,
                               uintptr_t arg3, uintptr_t result, uint32_t skip) {
    if (bench_trace_logger_active) {
        return;
    }
    bench_trace_logger_active = 1;
    if (bench_trace_enabled && bench_trace_count < BENCH_TRACE_MAX) {
        int index = bench_trace_count;
        bench_trace_entry *entry = &bench_trace_entries[index];
        entry->type = type;
        entry->size = arg1;
        entry->pointer = arg2;
        entry->result = result;
        void *frames[BENCH_TRACE_FRAMES + 2];
        int frame_count = backtrace(frames, BENCH_TRACE_FRAMES + 2);
        int copied = 0;
        for (int i = (int)skip + 1; i < frame_count && copied < BENCH_TRACE_FRAMES; i++) {
            entry->frames[copied++] = (uintptr_t)frames[i];
        }
        entry->frame_count = (uint32_t)copied;
        bench_trace_count = index + 1;
    }
    bench_trace_logger_active = 0;
}

int b27_mtrace_start(void) {
    if (bench_trace_slot == NULL) {
        bench_trace_slot = dlsym(RTLD_DEFAULT, "malloc_logger");
        if (bench_trace_slot == NULL) {
            return -1;
        }
    }
    bench_trace_previous = (bench_malloc_logger_t)(*(void **)bench_trace_slot);
    bench_trace_count = 0;
    bench_trace_enabled = 1;
    *(void **)bench_trace_slot = (void *)bench_trace_logger;
    return 0;
}

int b27_mtrace_stop(void) {
    if (bench_trace_slot != NULL) {
        *(void **)bench_trace_slot = (void *)bench_trace_previous;
    }
    bench_trace_enabled = 0;
    return bench_trace_count;
}

const char *b27_mtrace_dump(uintptr_t minimum_size, uintptr_t maximum_size, int allocation_only) {
    static char text[24000];
    size_t used = 0;
    text[0] = 0;
    int total = bench_trace_count;
    int lines = 0;
    for (int index = 0; index < total && lines < 120; index++) {
        bench_trace_entry *entry = &bench_trace_entries[index];
        int is_allocation = ((entry->type & 2) != 0);
        if (allocation_only && !is_allocation) {
            continue;
        }
        if (is_allocation) {
            if (entry->size < minimum_size || entry->size > maximum_size) {
                continue;
            }
        }
        int written = snprintf(text + used, sizeof text - used,
                               "%s%u:%llx:%llx:%llx:%llx:%llx:%llx:%llx",
                               lines > 0 ? "\n" : "",
                               entry->type,
                               (unsigned long long)entry->size,
                               (unsigned long long)entry->pointer,
                               (unsigned long long)entry->result,
                               entry->frame_count > 0 ? (unsigned long long)entry->frames[0] : 0ULL,
                               entry->frame_count > 1 ? (unsigned long long)entry->frames[1] : 0ULL,
                               entry->frame_count > 2 ? (unsigned long long)entry->frames[2] : 0ULL,
                               entry->frame_count > 3 ? (unsigned long long)entry->frames[3] : 0ULL);
        if (written <= 0 || used + (size_t)written >= sizeof text - 1) {
            break;
        }
        used += (size_t)written;
        lines++;
    }
    if (lines == 0) {
        return "empty";
    }
    return text;
}

int b27_mtrace_available(void) {
    return dlsym(RTLD_DEFAULT, "malloc_logger") != NULL ? 1 : 0;
}


#include <mach/mach.h>
#include <malloc/malloc.h>

#define BENCH_ZONE_MAX 12

typedef struct {
    malloc_zone_t *zone;
    void *(*original_malloc)(malloc_zone_t *, size_t);
    void (*original_free)(malloc_zone_t *, void *);
    void *(*original_realloc)(malloc_zone_t *, void *, size_t);
    void *(*original_calloc)(malloc_zone_t *, size_t, size_t);
    void *(*original_memalign)(malloc_zone_t *, size_t, size_t);
} bench_zone_hook;

static bench_zone_hook bench_zone_hooks[BENCH_ZONE_MAX];
static int bench_zone_hook_count = 0;
static volatile int bench_zone_enabled = 0;

static bench_zone_hook *bench_zone_find(malloc_zone_t *zone) {
    for (int index = 0; index < bench_zone_hook_count; index++) {
        if (bench_zone_hooks[index].zone == zone) {
            return &bench_zone_hooks[index];
        }
    }
    return NULL;
}

static void bench_zone_log(uint32_t type, uintptr_t size, uintptr_t pointer, uintptr_t limit) {
    if (bench_trace_logger_active) {
        return;
    }
    bench_trace_logger_active = 1;
    if (bench_zone_enabled && bench_trace_count < BENCH_TRACE_MAX) {
        int index = bench_trace_count;
        bench_trace_entry *entry = &bench_trace_entries[index];
        entry->type = type;
        entry->size = size;
        entry->pointer = pointer;
        entry->result = pointer;
        void *frames[BENCH_TRACE_FRAMES + 4];
        int frame_count = backtrace(frames, BENCH_TRACE_FRAMES + 4);
        int copied = 0;
        for (int i = 2; i < frame_count && copied < BENCH_TRACE_FRAMES; i++) {
            entry->frames[copied++] = (uintptr_t)frames[i];
        }
        entry->frame_count = (uint32_t)copied;
        bench_trace_count = index + 1;
    }
    bench_trace_logger_active = 0;
}

static void *bench_zone_malloc(malloc_zone_t *zone, size_t size) {
    bench_zone_hook *hook = bench_zone_find(zone);
    if (hook == NULL || hook->original_malloc == NULL) {
        return NULL;
    }
    void *pointer = hook->original_malloc(zone, size);
    bench_zone_log(2, (uintptr_t)size, (uintptr_t)pointer, 0);
    return pointer;
}

static void bench_zone_free(malloc_zone_t *zone, void *pointer) {
    bench_zone_hook *hook = bench_zone_find(zone);
    if (hook == NULL || hook->original_free == NULL) {
        return;
    }
    bench_zone_log(4, 0, (uintptr_t)pointer, 0);
    hook->original_free(zone, pointer);
}

static void *bench_zone_realloc(malloc_zone_t *zone, void *pointer, size_t size) {
    bench_zone_hook *hook = bench_zone_find(zone);
    if (hook == NULL || hook->original_realloc == NULL) {
        return NULL;
    }
    void *result = hook->original_realloc(zone, pointer, size);
    bench_zone_log(2, (uintptr_t)size, (uintptr_t)result, 0);
    return result;
}

static void *bench_zone_calloc(malloc_zone_t *zone, size_t count, size_t size) {
    bench_zone_hook *hook = bench_zone_find(zone);
    if (hook == NULL || hook->original_calloc == NULL) {
        return NULL;
    }
    void *pointer = hook->original_calloc(zone, count, size);
    bench_zone_log(2, (uintptr_t)(count * size), (uintptr_t)pointer, 0);
    return pointer;
}

static void *bench_zone_memalign(malloc_zone_t *zone, size_t alignment, size_t size) {
    bench_zone_hook *hook = bench_zone_find(zone);
    if (hook == NULL || hook->original_memalign == NULL) {
        return NULL;
    }
    void *pointer = hook->original_memalign(zone, alignment, size);
    bench_zone_log(2, (uintptr_t)size, (uintptr_t)pointer, 0);
    return pointer;
}

static kern_return_t bench_zone_reader(task_t task, vm_address_t address, vm_size_t size, void **local_memory) {
    *local_memory = (void *)address;
    return KERN_SUCCESS;
}

int b27_ztrace_start(void) {
    if (bench_zone_hook_count > 0) {
        for (int index = 0; index < bench_zone_hook_count; index++) {
            bench_zone_hook *hook = &bench_zone_hooks[index];
            hook->zone->malloc = bench_zone_malloc;
            hook->zone->free = bench_zone_free;
            hook->zone->realloc = bench_zone_realloc;
            hook->zone->calloc = bench_zone_calloc;
            hook->zone->memalign = bench_zone_memalign;
        }
        bench_trace_count = 0;
        bench_zone_enabled = 1;
        return bench_zone_hook_count;
    }
    vm_address_t *zones = NULL;
    unsigned int count = 0;
    malloc_get_all_zones(mach_task_self(), bench_zone_reader, &zones, &count);
    if (zones == NULL || count == 0) {
        return -1;
    }
    for (unsigned int index = 0; index < count && bench_zone_hook_count < BENCH_ZONE_MAX; index++) {
        malloc_zone_t *zone = (malloc_zone_t *)zones[index];
        if (zone == NULL || zone->malloc == NULL) {
            continue;
        }
        bench_zone_hook *hook = &bench_zone_hooks[bench_zone_hook_count];
        hook->zone = zone;
        hook->original_malloc = zone->malloc;
        hook->original_free = zone->free;
        hook->original_realloc = zone->realloc;
        hook->original_calloc = zone->calloc;
        hook->original_memalign = zone->memalign;
        if (hook->original_free == NULL) {
            continue;
        }
        zone->malloc = bench_zone_malloc;
        zone->free = bench_zone_free;
        zone->realloc = bench_zone_realloc;
        zone->calloc = bench_zone_calloc;
        zone->memalign = bench_zone_memalign;
        bench_zone_hook_count++;
    }
    bench_trace_count = 0;
    bench_zone_enabled = 1;
    return bench_zone_hook_count;
}

int b27_ztrace_stop(void) {
    bench_zone_enabled = 0;
    for (int index = 0; index < bench_zone_hook_count; index++) {
        bench_zone_hook *hook = &bench_zone_hooks[index];
        hook->zone->malloc = hook->original_malloc;
        hook->zone->free = hook->original_free;
        hook->zone->realloc = hook->original_realloc;
        hook->zone->calloc = hook->original_calloc;
        hook->zone->memalign = hook->original_memalign;
    }
    return bench_trace_count;
}

int b27_ztrace_installed(void) {
    return bench_zone_hook_count;
}
