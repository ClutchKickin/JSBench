// scaler_raw.c — raw IOSurfaceAcceleratorClient probes (chapter 334):
//   1. open the scaler driver's user client with a chosen type (0..3)
//   2. create IOSurfaces via the framework (sequential global IDs)
//   3. sel 1 init with the 432-byte struct (surface IDs at +0/+4)
//   4. sel 0/2 calls with swept input sizes/flags; dump out[0..15]
// The 0xC68 output struct (3176 bytes) carries the backing-buffer kernel VA
// and per-surface metadata (chapter 334) — if a surface resolves, out[0..15]
// are the fields the framework-surface test is looking for.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <IOKit/IOKitLib.h>
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <mach/vm_region.h>
#include <dlfcn.h>
#include <sys/mman.h>

static io_connect_t g_raw[4] = {0, 0, 0, 0};
static char g_last[4096];

static const char *rcs(kern_return_t k) {
    switch (k) {
        case KERN_SUCCESS: return "SUCCESS";
        case 0xe00002c2: return "BadArgument";
        case 0xe00002bc: return "Error";
        case 0xe00002c9: return "Dup";
        case 0xe00002d8: return "NotAttached";
        default: return "?";
    }
}

const char *b27_sraw_open(double type) {
    int t = (int)type;
    if (t < 0 || t > 3) return "sraw: type 0..3";
    if (g_raw[t]) { snprintf(g_last, sizeof g_last, "sraw: type %d already open conn=0x%x", t, g_raw[t]); return g_last; }
    CFMutableDictionaryRef m = IOServiceMatching("AppleM2ScalerCSCDriver");
    if (!m) return "sraw: matching failed";
    io_iterator_t it = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS || !it) {
        snprintf(g_last, sizeof g_last, "sraw: no service"); return g_last;
    }
    io_object_t svc = IOIteratorNext(it);
    IOObjectRelease(it);
    if (!svc) { snprintf(g_last, sizeof g_last, "sraw: no svc instance"); return g_last; }
    kern_return_t k = IOServiceOpen(svc, mach_task_self(), t, &g_raw[t]);
    IOObjectRelease(svc);
    snprintf(g_last, sizeof g_last, "sraw: open type %d -> 0x%x (%s)", t, g_raw[t], rcs(k));
    return g_last;
}

const char *b27_sraw_close(double type) {
    int t = (int)type;
    if (t < 0 || t > 3 || !g_raw[t]) return "sraw: not open";
    IOServiceClose(g_raw[t]);
    g_raw[t] = 0;
    return "sraw: closed";
}

// build the 432-byte init/transfer struct (chapter 333 layout)
static void build432(uint8_t *b, uint32_t idA, uint32_t idB, uint64_t flags,
                     uint64_t scale_fp, uint32_t w, uint32_t h,
                     uint32_t w2, uint32_t h2) {
    memset(b, 0, 432);
    *(uint32_t *)(b + 0) = idA;
    *(uint32_t *)(b + 4) = idB;
    *(uint64_t *)(b + 8) = 0;              // path selector: 0 = sync
    *(uint64_t *)(b + 32) = flags;
    *(uint64_t *)(b + 40) = scale_fp;      // scale X, 16.16 fixed point
    *(uint64_t *)(b + 48) = scale_fp;      // scale Y
    *(uint64_t *)(b + 56) = 0;             // offset X
    *(uint64_t *)(b + 64) = 0;             // offset Y
    // Framework layout: src dimensions at +0x48/+0x4c, dst at +0x70/+0x74.
    // (+0x60/+0x68 are optional crop/scale fields; the framework leaves them zero
    // when no options dictionary is supplied.)
    *(uint32_t *)(b + 0x48) = w;
    *(uint32_t *)(b + 0x4c) = h;
    *(uint32_t *)(b + 0x70) = w2;
    *(uint32_t *)(b + 0x74) = h2;
}

static const char *do_sraw_init(int t, uint64_t flags, uint64_t scale_fp) {
    if (t < 0 || t > 3 || !g_raw[t]) return "sraw: not open";
    // two framework surfaces: A small, B bigger (sequential global IDs)
    CFTypeRef (*sc)(CFDictionaryRef) = NULL;
    void *h = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
    if (!h) h = dlopen("/System/Library/PrivateFrameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
    if (!h) return "sraw: no IOSurface fw";
    sc = (CFTypeRef (*)(CFDictionaryRef))dlsym(h, "IOSurfaceCreate");
    uint32_t (*gid)(void *) = (uint32_t (*)(void *))dlsym(h, "IOSurfaceGetID");
    if (!sc || !gid) return "sraw: no IOSurface syms";

    void *surf[2];
    uint32_t ids[2];
    int ws[2] = {32, 64}, hs[2] = {32, 64};
    for (int i = 0; i < 2; i++) {
        int w = ws[i], hh = hs[i], bpe = 4, pf = 0x42475241;
        CFNumberRef W = CFNumberCreate(NULL, kCFNumberIntType, &w);
        CFNumberRef H = CFNumberCreate(NULL, kCFNumberIntType, &hh);
        CFNumberRef B = CFNumberCreate(NULL, kCFNumberIntType, &bpe);
        CFNumberRef P = CFNumberCreate(NULL, kCFNumberIntType, &pf);
        const void *vk[4] = { CFSTR("IOSurfaceWidth"), CFSTR("IOSurfaceHeight"),
                              CFSTR("IOSurfaceBytesPerElement"), CFSTR("IOSurfacePixelFormat") };
        const void *vv[4] = { W, H, B, P };
        CFDictionaryRef d = CFDictionaryCreate(NULL, vk, vv, 4,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
        surf[i] = (void *)sc(d);
        CFRelease(d); CFRelease(W); CFRelease(H); CFRelease(B); CFRelease(P);
        ids[i] = surf[i] ? gid(surf[i]) : 0;
    }
    snprintf(g_last, sizeof g_last, "sraw: ids A=0x%x B=0x%x flags=0x%llx scale=%llu",
             ids[0], ids[1], (unsigned long long)flags, (unsigned long long)scale_fp);

    uint8_t b432[432];
    build432(b432, ids[0], ids[1], flags, scale_fp, ws[0], hs[0], ws[1], hs[1]);
    // The framework calls io_connect_method(conn, 1, struct=432, no output).
    // Passing an output buffer where the method declares none makes the
    // dispatcher reject the call with kIOReturnBadArgument before the handler.
    kern_return_t k = IOConnectCallStructMethod(g_raw[t], 1, b432, 432, NULL, NULL);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
             " | sel1 init rc=0x%x %s (no out)", k, rcs(k));
    for (int i = 0; i < 2; i++) if (surf[i]) CFRelease(surf[i]);
    return g_last;
}

const char *b27_sraw_init(double type) {
    return do_sraw_init((int)type, 0x3F, 0x20000);
}

const char *b27_sraw_init_ex(double type, double flags, double scale_fp) {
    return do_sraw_init((int)type, (uint64_t)flags, (uint64_t)scale_fp);
}

// Create a framework accelerator, steal its io_connect_t from +0x24, then
// call raw selectors on the already-initialised client.
const char *b27_sraw_fw_probe(double mode) {
    (void)mode;
    g_last[0] = 0;

    CFTypeRef (*sc)(CFDictionaryRef) =
        (CFTypeRef (*)(CFDictionaryRef))dlsym(RTLD_DEFAULT, "IOSurfaceCreate");
    uint32_t (*gid)(void *) =
        (uint32_t (*)(void *))dlsym(RTLD_DEFAULT, "IOSurfaceGetID");
    if (!sc || !gid) {
        void *ih = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
        if (ih) {
            sc = (CFTypeRef (*)(CFDictionaryRef))dlsym(ih, "IOSurfaceCreate");
            gid = (uint32_t (*)(void *))dlsym(ih, "IOSurfaceGetID");
        }
    }
    if (!sc || !gid) return "fw: no IOSurface symbols";

    void *surf[2] = {0, 0};
    uint32_t ids[2] = {0, 0};
    int ws[2] = {32, 64}, hs[2] = {32, 64};
    for (int i = 0; i < 2; i++) {
        int w = ws[i], hh = hs[i], bpe = 4, pf = 0x42475241;
        CFNumberRef W = CFNumberCreate(NULL, kCFNumberIntType, &w);
        CFNumberRef H = CFNumberCreate(NULL, kCFNumberIntType, &hh);
        CFNumberRef B = CFNumberCreate(NULL, kCFNumberIntType, &bpe);
        CFNumberRef P = CFNumberCreate(NULL, kCFNumberIntType, &pf);
        const void *vk[4] = { CFSTR("IOSurfaceWidth"), CFSTR("IOSurfaceHeight"),
                              CFSTR("IOSurfaceBytesPerElement"), CFSTR("IOSurfacePixelFormat") };
        const void *vv[4] = { W, H, B, P };
        CFDictionaryRef d = CFDictionaryCreate(NULL, vk, vv, 4,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
        surf[i] = (void *)sc(d);
        CFRelease(d); CFRelease(W); CFRelease(H); CFRelease(B); CFRelease(P);
        ids[i] = surf[i] ? gid(surf[i]) : 0;
    }
    snprintf(g_last, sizeof g_last, "fw: ids A=0x%x B=0x%x", ids[0], ids[1]);

    void *fh = dlopen("/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator", RTLD_LAZY);
    if (!fh) { for (int i=0;i<2;i++) if (surf[i]) CFRelease(surf[i]); return "fw: no framework"; }
    typedef int (*CreateFn)(void *, void *, void **);
    CreateFn create = (CreateFn)dlsym(fh, "IOSurfaceAcceleratorCreate");
    if (!create) { for (int i=0;i<2;i++) if (surf[i]) CFRelease(surf[i]); return "fw: no create"; }
    void *accel = NULL;
    int crc = create(NULL, NULL, &accel);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
             " | create rc=%d accel=%p", crc, accel);
    if (!accel) { for (int i=0;i<2;i++) if (surf[i]) CFRelease(surf[i]); return g_last; }

    uint32_t conn = *(uint32_t *)((char *)accel + 0x24);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
             " conn=0x%x", conn);

    typedef int (*TransformFn)(void *, void *, void *, void *, void *, void *, void *);
    TransformFn tf = (TransformFn)dlsym(fh, "IOSurfaceAcceleratorTransformSurface");
    int trc = tf ? tf(accel, surf[0], surf[1], NULL, NULL, NULL, NULL) : -2;
    // The framework built the 432-byte struct on its stack; capture it before
    // calling anything else (stack memory is still ours).
    uint8_t captured[432];
    int captured_ok = 0;
    if (trc == 0) {
        uintptr_t spv = 0;
        __asm__ volatile("mov %0, sp" : "=r"(spv));
        for (uintptr_t a = spv - 0x8000; a + 432 < spv; a += 8) {
            uint8_t *p = (uint8_t *)a;
            uint32_t id0, id1, sw, sh, dw, dh;
            memcpy(&id0, p + 0, 4); memcpy(&id1, p + 4, 4);
            memcpy(&sw, p + 0x48, 4); memcpy(&sh, p + 0x4c, 4);
            memcpy(&dw, p + 0x70, 4); memcpy(&dh, p + 0x74, 4);
            if (id0 == ids[0] && id1 == ids[1] &&
                sw == (uint32_t)ws[0] && sh == (uint32_t)hs[0] &&
                dw == (uint32_t)ws[1] && dh == (uint32_t)hs[1]) {
                memcpy(captured, p, 432);
                captured_ok = 1;
                break;
            }
        }
    }
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
             " | fwTransform rc=%d captured=%d", trc, captured_ok);

    if (captured_ok) {
        uint64_t fl = 0, s0 = 0, s1 = 0, s2 = 0, s3 = 0, p50 = 0, p58 = 0;
        memcpy(&fl, captured + 0x20, 8);
        memcpy(&s0, captured + 0x28, 8);
        memcpy(&s1, captured + 0x38, 8);
        memcpy(&s2, captured + 0x60, 8);
        memcpy(&p50, captured + 0x50, 8);
        memcpy(&p58, captured + 0x58, 8);
        snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
                 " flags=0x%llx r28=0x%llx r38=0x%llx r60=0x%llx p50=0x%llx p58=0x%llx",
                 (unsigned long long)fl, (unsigned long long)s0,
                 (unsigned long long)s1, (unsigned long long)s2,
                 (unsigned long long)p50, (unsigned long long)p58);
        // Nonzero 8-byte words of the captured framework struct.
        for (int off = 0; off + 8 <= 432; off += 8) {
            uint64_t q = 0;
            memcpy(&q, captured + off, 8);
            if (!q) continue;
            snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
                     " %02x:%llx", off, (unsigned long long)q);
        }
        kern_return_t ck = IOConnectCallStructMethod(conn, 1, captured, 432, NULL, NULL);
        snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
                 " | captured sel1 rc=0x%x %s (no out)", ck, rcs(ck));
    }

    uint8_t b432[432];
    build432(b432, ids[0], ids[1], 0x3F, 0, ws[0], hs[0], ws[1], hs[1]);
    uint8_t out[4096];
    size_t olen = sizeof out;
    kern_return_t k = IOConnectCallStructMethod(conn, 1, b432, 432, NULL, NULL);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
             " | fw sel1 rc=0x%x %s (no out)", k, rcs(k));

    memset(out, 0xAA, sizeof out);
    olen = sizeof out;
    k = IOConnectCallStructMethod(conn, 2, NULL, 0, out, &olen);
    uint64_t o0 = 0; if (olen >= 8) memcpy(&o0, out, 8);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
             " | fw sel2(0) rc=0x%x %s olen=%zu out0=0x%llx",
             k, rcs(k), olen, (unsigned long long)o0);

    CFRelease(accel);
    for (int i = 0; i < 2; i++) if (surf[i]) CFRelease(surf[i]);
    return g_last;
}

const char *b27_sraw_call(double type, double sel, double insize, double flags) {
    int t = (int)type;
    if (t < 0 || t > 3 || !g_raw[t]) return "sraw: not open";
    int s = (int)sel;
    if (s < 0 || s > 11) return "sraw: sel 0..11";
    size_t isz = (size_t)insize;
    if (isz > 432) isz = 432;
    static uint8_t in[432];
    memset(in, 0, sizeof in);
    *(uint64_t *)(in + 32) = (uint64_t)flags;
    static uint8_t out[4096];
    memset(out, 0xAA, sizeof out);
    size_t olen = sizeof out;
    kern_return_t k = IOConnectCallStructMethod(g_raw[t], s, in, isz, out, &olen);
    char *p = g_last;
    snprintf(p, sizeof g_last, "sraw: sel %d in=%zu rc=%s olen=%u out[0..15]:",
             s, isz, rcs(k), olen);
    p += strlen(p);
    for (int i = 0; i < 16 && 8 * (i + 1) <= (int)olen; i++) {
        uint64_t v;
        memcpy(&v, out + 8 * i, 8);
        snprintf(p, sizeof g_last - (p - g_last), " [%d]=0x%llx", i, (unsigned long long)v);
        p += strlen(p);
    }
    return g_last;
}

// End-to-end pixel test: fill src with a pattern, transform src->dst with the
// raw sel-1 sync path, optionally issue one more selector on the same client,
// then read dst back through its CPU mapping.
static const char *px_run(int t, uint64_t flags, uint64_t scale_fp, int sel, size_t outsize, int no_input) {
    if (t < 0 || t > 3 || !g_raw[t]) return "sraw: not open";

    void *ih = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
    if (!ih) ih = dlopen("/System/Library/PrivateFrameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
    if (!ih) return "px: no IOSurface fw";
    CFTypeRef (*sc)(CFDictionaryRef) = (CFTypeRef (*)(CFDictionaryRef))dlsym(ih, "IOSurfaceCreate");
    uint32_t (*gid)(void *) = (uint32_t (*)(void *))dlsym(ih, "IOSurfaceGetID");
    kern_return_t (*lk)(void *, uint32_t, uint32_t *) =
        (kern_return_t (*)(void *, uint32_t, uint32_t *))dlsym(ih, "IOSurfaceLock");
    kern_return_t (*ulk)(void *, uint32_t, uint32_t *) =
        (kern_return_t (*)(void *, uint32_t, uint32_t *))dlsym(ih, "IOSurfaceUnlock");
    void *(*base)(void *) = (void *(*)(void *))dlsym(ih, "IOSurfaceGetBaseAddress");
    size_t (*bpr)(void *) = (size_t (*)(void *))dlsym(ih, "IOSurfaceGetBytesPerRow");
    if (!sc || !gid || !lk || !ulk || !base || !bpr) return "px: missing syms";

    int ws[2] = {32, 64}, hs[2] = {32, 64};
    void *surf[2] = {0, 0};
    uint32_t ids[2] = {0, 0};
    for (int i = 0; i < 2; i++) {
        int w = ws[i], hh = hs[i], bpe = 4, pf = 0x42475241;
        CFNumberRef W = CFNumberCreate(NULL, kCFNumberIntType, &w);
        CFNumberRef H = CFNumberCreate(NULL, kCFNumberIntType, &hh);
        CFNumberRef B = CFNumberCreate(NULL, kCFNumberIntType, &bpe);
        CFNumberRef P = CFNumberCreate(NULL, kCFNumberIntType, &pf);
        const void *vk[4] = { CFSTR("IOSurfaceWidth"), CFSTR("IOSurfaceHeight"),
                              CFSTR("IOSurfaceBytesPerElement"), CFSTR("IOSurfacePixelFormat") };
        const void *vv[4] = { W, H, B, P };
        CFDictionaryRef d = CFDictionaryCreate(NULL, vk, vv, 4,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
        surf[i] = (void *)sc(d);
        CFRelease(d); CFRelease(W); CFRelease(H); CFRelease(B); CFRelease(P);
        if (!surf[i]) { for (int j = 0; j < i; j++) CFRelease(surf[j]); return "px: surface create failed"; }
        ids[i] = gid(surf[i]);
    }

    // Pattern in src: B=x*8, G=y*8, R=0x40, A=0xFF.
    uint32_t seed = 0;
    lk(surf[0], 0, &seed);
    uint8_t *sb = (uint8_t *)base(surf[0]);
    size_t srow = bpr(surf[0]);
    for (int y = 0; y < hs[0]; y++)
        for (int x = 0; x < ws[0]; x++) {
            uint8_t *p = sb + (size_t)y * srow + (size_t)x * 4;
            p[0] = (uint8_t)(x * 8); p[1] = (uint8_t)(y * 8);
            p[2] = 0x40; p[3] = 0xFF;
        }
    ulk(surf[0], 0, &seed);

    lk(surf[1], 0, &seed);
    uint8_t *db = (uint8_t *)base(surf[1]);
    size_t drow = bpr(surf[1]);
    for (int y = 0; y < hs[1]; y++)
        memset(db + (size_t)y * drow, 0xAA, (size_t)ws[1] * 4);
    ulk(surf[1], 0, &seed);

    uint8_t b432[432];
    build432(b432, ids[0], ids[1], (uint64_t)flags, (uint64_t)scale_fp,
             ws[0], hs[0], ws[1], hs[1]);
    kern_return_t k = IOConnectCallStructMethod(g_raw[t], 1, b432, 432, NULL, NULL);

    static uint8_t out[4096];
    size_t olen = 0;
    kern_return_t pk = 0;
    int have_post = (sel >= 0 && sel <= 11);
    if (have_post && sel == 4) {
        // sel4 surface-wiring descriptor (0x20 bytes):
        //   +0x00 width, +0x04 9, +0x08 0x20, +0x0c height,
        //   +0x10 9, +0x14 0x20, +0x18 user pointer.
        static uint8_t wirebuf[0x2000];
        memset(wirebuf, 0x5A, sizeof wirebuf);
        uint8_t d[0x20];
        memset(d, 0, sizeof d);
        *(uint32_t *)(d + 0x00) = (uint32_t)flags;
        *(uint32_t *)(d + 0x04) = 9;
        *(uint32_t *)(d + 0x08) = 0x20;
        *(uint32_t *)(d + 0x0c) = (uint32_t)scale_fp;
        *(uint32_t *)(d + 0x10) = 9;
        *(uint32_t *)(d + 0x14) = 0x20;
        *(uint64_t *)(d + 0x18) = (uint64_t)(uintptr_t)wirebuf;
        pk = IOConnectCallStructMethod(g_raw[t], 4, d, sizeof d, NULL, NULL);
        olen = 0;
    } else if (have_post && sel == 9) {
        // sel9 takes a 16-byte struct of two USER pointers: a 432-byte
        // command block and a 24-byte property block. It creates memory
        // descriptors over them and calls the CommApi vtable.
        uint8_t props[24];
        memset(props, 0, sizeof props);
        uint64_t ptrs[2] = { (uint64_t)(uintptr_t)b432, (uint64_t)(uintptr_t)props };
        pk = IOConnectCallStructMethod(g_raw[t], 9, ptrs, sizeof ptrs, NULL, NULL);
        olen = 0;
    } else if (have_post) {
        if (outsize > sizeof out) outsize = sizeof out;
        memset(out, 0xAA, sizeof out);
        olen = outsize;
        pk = IOConnectCallStructMethod(g_raw[t], sel,
                                       no_input ? NULL : b432,
                                       no_input ? 0 : 432,
                                       outsize ? out : NULL, outsize ? &olen : NULL);
    }

    uint64_t sum = 0;
    int minx = 999, miny = 999, maxx = -1, maxy = -1;
    lk(surf[1], 0, &seed);
    db = (uint8_t *)base(surf[1]);
    drow = bpr(surf[1]);
    for (int y = 0; y < hs[1]; y++)
        for (int x = 0; x < ws[1]; x++) {
            uint8_t *p = db + (size_t)y * drow + (size_t)x * 4;
            int diff = 0;
            for (int c = 0; c < 4; c++) { sum += p[c]; if (p[c] != 0xAA) diff = 1; }
            if (diff) {
                if (x < minx) minx = x;
                if (x > maxx) maxx = x;
                if (y < miny) miny = y;
                if (y > maxy) maxy = y;
            }
        }
    uint8_t *p00 = db;
    uint8_t *pcc = db + (size_t)(hs[1] / 2) * drow + (size_t)(ws[1] / 2) * 4;
    snprintf(g_last, sizeof g_last,
             "px: ids A=0x%x B=0x%x %dx%d->%dx%d flags=0x%llx scale=%llu | "
             "sel1 rc=0x%x %s | dst sum=0x%llx bbox=%d,%d..%d,%d "
             "p00=%02x%02x%02x%02x pcc=%02x%02x%02x%02x",
             ids[0], ids[1], ws[0], hs[0], ws[1], hs[1],
             (unsigned long long)flags, (unsigned long long)scale_fp,
             k, rcs(k), (unsigned long long)sum, minx, miny, maxx, maxy,
             p00[0], p00[1], p00[2], p00[3],
             pcc[0], pcc[1], pcc[2], pcc[3]);

    if (have_post) {
        char *p = g_last + strlen(g_last);
        snprintf(p, sizeof g_last - (p - g_last),
                 " | post sel=%d rc=0x%x %s olen=%zu", sel, pk, rcs(pk), olen);
        p = g_last + strlen(g_last);
        int shown = 0;
        for (int i = 0; i < 32 && 8 * (i + 1) <= (int)olen; i++) {
            uint64_t q;
            memcpy(&q, out + 8 * i, 8);
            if (!q && i > 3) continue;
            snprintf(p, sizeof g_last - (p - g_last), " [%d]=0x%llx", i, (unsigned long long)q);
            p = g_last + strlen(g_last);
            if (++shown >= 12) break;
        }
        if (sel == 11 && olen <= 664) {
            snprintf(p, sizeof g_last - (p - g_last), "\nhex:");
            p = g_last + strlen(g_last);
            for (size_t i = 0; i < olen; i++) {
                snprintf(p, sizeof g_last - (p - g_last), "%02x", out[i]);
                p += 2;
            }
            *p = 0;
        }
    }

    // 32x32 occupancy map of the destination (2x2 pixels per cell).
    char *mp = g_last + strlen(g_last);
    snprintf(mp, sizeof g_last - (mp - g_last), "\nmap:");
    mp = g_last + strlen(g_last);
    for (int by = 0; by < hs[1] / 2; by++) {
        *mp++ = '\n';
        for (int bx = 0; bx < ws[1] / 2; bx++) {
            int hit = 0;
            for (int dy = 0; dy < 2 && !hit; dy++)
                for (int dx = 0; dx < 2 && !hit; dx++) {
                    uint8_t *p = db + (size_t)(by * 2 + dy) * drow + (size_t)(bx * 2 + dx) * 4;
                    for (int c = 0; c < 4; c++) if (p[c] != 0xAA) { hit = 1; break; }
                }
            *mp++ = hit ? '#' : '.';
        }
    }
    *mp = 0;
    ulk(surf[1], 0, &seed);
    for (int i = 0; i < 2; i++) CFRelease(surf[i]);
    return g_last;
}

const char *b27_sraw_pixels(double type, double flags, double scale_fp) {
    return px_run((int)type, (uint64_t)flags, (uint64_t)scale_fp, -1, 0, 0);
}

// Surface-lifetime probe: transform from a live / random / released source ID.
const char *b27_sraw_lifetime(double type, double mode) {
    int t = (int)type;
    if (t < 0 || t > 3 || !g_raw[t]) return "life: not open";
    int m = (int)mode;

    void *ih = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
    if (!ih) ih = dlopen("/System/Library/PrivateFrameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
    if (!ih) return "life: no IOSurface fw";
    CFTypeRef (*sc)(CFDictionaryRef) = (CFTypeRef (*)(CFDictionaryRef))dlsym(ih, "IOSurfaceCreate");
    uint32_t (*gid)(void *) = (uint32_t (*)(void *))dlsym(ih, "IOSurfaceGetID");
    kern_return_t (*lk)(void *, uint32_t, uint32_t *) =
        (kern_return_t (*)(void *, uint32_t, uint32_t *))dlsym(ih, "IOSurfaceLock");
    kern_return_t (*ulk)(void *, uint32_t, uint32_t *) =
        (kern_return_t (*)(void *, uint32_t, uint32_t *))dlsym(ih, "IOSurfaceUnlock");
    void *(*base)(void *) = (void *(*)(void *))dlsym(ih, "IOSurfaceGetBaseAddress");
    size_t (*bpr)(void *) = (size_t (*)(void *))dlsym(ih, "IOSurfaceGetBytesPerRow");
    if (!sc || !gid || !lk || !ulk || !base || !bpr) return "life: missing syms";

    int ws[2] = {32, 64}, hs[2] = {32, 64};
    void *surf[2] = {0, 0};
    uint32_t ids[2] = {0, 0};
    for (int i = 0; i < 2; i++) {
        int w = ws[i], hh = hs[i], bpe = 4, pf = 0x42475241;
        CFNumberRef W = CFNumberCreate(NULL, kCFNumberIntType, &w);
        CFNumberRef H = CFNumberCreate(NULL, kCFNumberIntType, &hh);
        CFNumberRef B = CFNumberCreate(NULL, kCFNumberIntType, &bpe);
        CFNumberRef P = CFNumberCreate(NULL, kCFNumberIntType, &pf);
        const void *vk[4] = { CFSTR("IOSurfaceWidth"), CFSTR("IOSurfaceHeight"),
                              CFSTR("IOSurfaceBytesPerElement"), CFSTR("IOSurfacePixelFormat") };
        const void *vv[4] = { W, H, B, P };
        CFDictionaryRef d = CFDictionaryCreate(NULL, vk, vv, 4,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
        surf[i] = (void *)sc(d);
        CFRelease(d); CFRelease(W); CFRelease(H); CFRelease(B); CFRelease(P);
        if (surf[i]) ids[i] = gid(surf[i]);
    }
    uint32_t src = ids[0];
    if (m == 0) {
        src = 0xDEADBEEFu;
    } else if (m == 1) {
        if (surf[0]) { CFRelease(surf[0]); surf[0] = NULL; }
    }

    uint8_t b432[432];
    build432(b432, src, ids[1], 0x3000, 0, ws[0], hs[0], ws[1], hs[1]);
    kern_return_t k = IOConnectCallStructMethod(g_raw[t], 1, b432, 432, NULL, NULL);

    uint64_t sum = 0;
    int minx = 999, miny = 999, maxx = -1, maxy = -1;
    if (surf[1]) {
        uint32_t seed = 0;
        lk(surf[1], 0, &seed);
        uint8_t *db = (uint8_t *)base(surf[1]);
        size_t drow = bpr(surf[1]);
        for (int y = 0; y < hs[1]; y++)
            for (int x = 0; x < ws[1]; x++) {
                uint8_t *p = db + (size_t)y * drow + (size_t)x * 4;
                for (int c = 0; c < 4; c++) sum += p[c];
                if (p[0] || p[1] || p[2] || p[3]) {
                    if (x < minx) minx = x; if (x > maxx) maxx = x;
                    if (y < miny) miny = y; if (y > maxy) maxy = y;
                }
            }
        ulk(surf[1], 0, &seed);
    }
    snprintf(g_last, sizeof g_last,
             "life: mode=%d src=0x%x dst=0x%x | sel1 rc=0x%x %s | dst sum=0x%llx bbox=%d,%d..%d,%d",
             m, src, ids[1], k, rcs(k), (unsigned long long)sum, minx, miny, maxx, maxy);
    if (surf[0]) CFRelease(surf[0]);
    if (surf[1]) CFRelease(surf[1]);
    return g_last;
}

static void append_region(char *buf, size_t cap, const char *tag, uint64_t a) {
    vm_address_t region = (vm_address_t)a;
    vm_size_t rsize = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj = MACH_PORT_NULL;
    kern_return_t r = vm_region_64(mach_task_self(), &region, &rsize,
                                   VM_REGION_BASIC_INFO_64,
                                   (vm_region_info_t)&info, &cnt, &obj);
    if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
    size_t n = strlen(buf);
    if (r == KERN_SUCCESS) {
        snprintf(buf + n, cap - n, " %s=0x%llx region=0x%llx-0x%llx prot=%d",
                 tag, (unsigned long long)a, (unsigned long long)region,
                 (unsigned long long)(region + rsize), (int)info.protection);
    } else {
        snprintf(buf + n, cap - n, " %s=0x%llx unmapped rc=0x%x",
                 tag, (unsigned long long)a, r);
    }
}

// IOSurfaceRoot sel0 create with IOSurfaceAddress: user vs kernel VA.
const char *b27_isurf_addr(double mode) {
    int m = (int)mode;
    g_last[0] = 0;
    CFMutableDictionaryRef match = IOServiceMatching("IOSurfaceRoot");
    if (!match) return "isa: no matching";
    io_iterator_t it = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, match, &it) != KERN_SUCCESS || !it)
        return "isa: no service";
    io_service_t svc = IOIteratorNext(it);
    IOObjectRelease(it);
    if (!svc) return "isa: no instance";
    io_connect_t conn = 0;
    kern_return_t k = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    IOObjectRelease(svc);
    if (k != KERN_SUCCESS || !conn) { snprintf(g_last, sizeof g_last, "isa: open 0x%x", k); return g_last; }

    static uint8_t out[0xC68];
    size_t olen = sizeof out;
    uint64_t scalar = 0;
    char xml[2048];
    int n = snprintf(xml, sizeof xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
        "<plist version=\"1.0\"><dict>"
        "<key>IOSurfaceWidth</key><integer>64</integer>"
        "<key>IOSurfaceHeight</key><integer>64</integer>"
        "<key>IOSurfaceBytesPerElement</key><integer>4</integer>"
        "<key>IOSurfacePixelFormat</key><integer>1111970369</integer>"
        "<key>IOSurfaceAllocSize</key><integer>16384</integer>"
        "</dict></plist>");
    k = IOConnectCallMethod(conn, 0, &scalar, 1, xml, (size_t)n + 1, NULL, NULL, out, &olen);
    uint64_t a0 = 0, a3 = 0, a4 = 0, a5 = 0, a6 = 0;
    if (olen >= 0x38) {
        memcpy(&a0, out + 0x00, 8); memcpy(&a3, out + 0x18, 8);
        memcpy(&a4, out + 0x20, 8); memcpy(&a5, out + 0x28, 8);
        memcpy(&a6, out + 0x30, 8);
    }
    snprintf(g_last, sizeof g_last,
             "isa: normal rc=0x%x olen=%zu id=0x%llx va=0x%llx alloc=0x%llx %llux%llu",
             k, olen, (unsigned long long)a3, (unsigned long long)a0,
             (unsigned long long)a4, (unsigned long long)a5, (unsigned long long)a6);
    if (m == 0) { IOServiceClose(conn); return g_last; }
    if (m == 6) {
        uint64_t p1 = 0, p2 = 0;
        if (olen >= 0x18) {
            memcpy(&p1, out + 0x08, 8);
            memcpy(&p2, out + 0x10, 8);
        }
        snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
                 " | out1=0x%llx out2=0x%llx", (unsigned long long)p1, (unsigned long long)p2);
        append_region(g_last, sizeof g_last, "out1", p1);
        append_region(g_last, sizeof g_last, "out2", p2);
        IOServiceClose(conn);
        return g_last;
    }
    if (m == 3) {
        void *ih = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
        if (!ih) ih = dlopen("/System/Library/PrivateFrameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
        if (ih) {
            void *(*lookup)(uint32_t) = (void *(*)(uint32_t))dlsym(ih, "IOSurfaceLookup");
            void *(*base)(void *) = (void *(*)(void *))dlsym(ih, "IOSurfaceGetBaseAddress");
            if (lookup && base && a3) {
                void *s = lookup((uint32_t)a3);
                void *b = s ? base(s) : NULL;
                snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
                         " | self id=0x%llx c68va=0x%llx userbase=%p match=%d",
                         (unsigned long long)a3, (unsigned long long)a0, b,
                         (b && (uint64_t)(uintptr_t)b == a0));
                if (s) CFRelease(s);
            }
        }
        IOServiceClose(conn);
        return g_last;
    }

    uint64_t addr = 0, size = 0x4000;
    if (m == 1) {
        void *p = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p == MAP_FAILED) { IOServiceClose(conn); return "isa: mmap failed"; }
        addr = (uint64_t)(uintptr_t)p;
    } else if (m == 2) {
        addr = a0; size = a4 ? a4 : 0x4000;
    } else if (m == 4) {
        // Kernel VA probe: canonical kernel address, expected unmapped in the app.
        addr = 0xfffffe0000000000ULL; size = 0x4000;
    } else if (m == 5) {
        // AddressOffset probe: offset larger than the 0x4000 allocation.
        void *p = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p == MAP_FAILED) { IOServiceClose(conn); return "isa: mmap failed"; }
        addr = (uint64_t)(uintptr_t)p; size = 0x4000;
    } else {
        IOServiceClose(conn); return "isa: mode 0..6";
    }
    n = snprintf(xml, sizeof xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
        "<plist version=\"1.0\"><dict>"
        "<key>IOSurfaceAddress</key><integer>%llu</integer>"
        "<key>IOSurfaceAllocSize</key><integer>%llu</integer>"
        "%s"
        "</dict></plist>",
        (unsigned long long)addr, (unsigned long long)size,
        (m == 5) ? "<key>IOSurfaceAddressOffset</key><integer>32768</integer>" : "");
    memset(out, 0xAA, sizeof out);
    olen = sizeof out;
    k = IOConnectCallMethod(conn, 0, &scalar, 1, xml, (size_t)n + 1, NULL, NULL, out, &olen);
    uint64_t b0 = 0, b3 = 0, b4 = 0;
    if (olen >= 0x28) {
        memcpy(&b0, out + 0x00, 8); memcpy(&b3, out + 0x18, 8);
        memcpy(&b4, out + 0x20, 8);
    }
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
             " | mode=%d req=0x%llx size=0x%llx rc=0x%x olen=%zu id=0x%llx va=0x%llx alloc=0x%llx",
             m, (unsigned long long)addr, (unsigned long long)size, k, olen,
             (unsigned long long)b3, (unsigned long long)b0, (unsigned long long)b4);
    IOServiceClose(conn);
    return g_last;
}

// User-address surface as a raw-scaler source; optional unmap/remap lifetime test.
const char *b27_isurf_scaler(double mode) {
    int m = (int)mode;
    g_last[0] = 0;
    const char *op = b27_sraw_open(0);
    if (!g_raw[0]) { snprintf(g_last, sizeof g_last, "isus: %s", op); return g_last; }
    void *va = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (va == MAP_FAILED) { b27_sraw_close(0); return "isus: mmap failed"; }
    memset(va, 0xAA, 0x4000);

    CFMutableDictionaryRef match = IOServiceMatching("IOSurfaceRoot");
    io_iterator_t it = 0;
    if (!match || IOServiceGetMatchingServices(kIOMainPortDefault, match, &it) != KERN_SUCCESS || !it)
        return "isus: no root";
    io_service_t svc = IOIteratorNext(it);
    IOObjectRelease(it);
    if (!svc) return "isus: no svc";
    io_connect_t conn = 0;
    kern_return_t k = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    IOObjectRelease(svc);
    if (k != KERN_SUCCESS || !conn) { snprintf(g_last, sizeof g_last, "isus: open 0x%x", k); return g_last; }

    static uint8_t out[0xC68];
    size_t olen = sizeof out;
    uint64_t scalar = 0;
    char xml[2048];
    int n = snprintf(xml, sizeof xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
        "<plist version=\"1.0\"><dict>"
        "<key>IOSurfaceAddress</key><integer>%llu</integer>"
        "<key>IOSurfaceAllocSize</key><integer>16384</integer>"
        "<key>IOSurfaceWidth</key><integer>64</integer>"
        "<key>IOSurfaceHeight</key><integer>64</integer>"
        "<key>IOSurfaceBytesPerElement</key><integer>4</integer>"
        "<key>IOSurfacePixelFormat</key><integer>1111970369</integer>"
        "</dict></plist>", (unsigned long long)(uintptr_t)va);
    k = IOConnectCallMethod(conn, 0, &scalar, 1, xml, (size_t)n + 1, NULL, NULL, out, &olen);
    uint64_t sid = 0, sva = 0, salloc = 0;
    if (olen >= 0x28) {
        memcpy(&sva, out, 8); memcpy(&sid, out + 0x18, 8); memcpy(&salloc, out + 0x20, 8);
    }
    snprintf(g_last, sizeof g_last, "isus: user-src rc=0x%x id=0x%llx va=0x%llx(0x%llx) alloc=0x%llx ",
             k, (unsigned long long)sid, (unsigned long long)sva,
             (unsigned long long)(uintptr_t)va, (unsigned long long)salloc);
    if (k != KERN_SUCCESS || !sid) { IOServiceClose(conn); return g_last; }

    // Destination surface via the framework.
    void *ih = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
    if (!ih) ih = dlopen("/System/Library/PrivateFrameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
    if (!ih) { IOServiceClose(conn); return "isus: no fw"; }
    CFTypeRef (*sc)(CFDictionaryRef) = (CFTypeRef (*)(CFDictionaryRef))dlsym(ih, "IOSurfaceCreate");
    uint32_t (*gid)(void *) = (uint32_t (*)(void *))dlsym(ih, "IOSurfaceGetID");
    void *(*base)(void *) = (void *(*)(void *))dlsym(ih, "IOSurfaceGetBaseAddress");
    size_t (*bpr)(void *) = (size_t (*)(void *))dlsym(ih, "IOSurfaceGetBytesPerRow");
    if (!sc || !gid || !base || !bpr) { IOServiceClose(conn); return "isus: no syms"; }
    int w = 64, h = 64, bpe = 4, pf = 0x42475241;
    CFNumberRef W = CFNumberCreate(NULL, kCFNumberIntType, &w);
    CFNumberRef H = CFNumberCreate(NULL, kCFNumberIntType, &h);
    CFNumberRef B = CFNumberCreate(NULL, kCFNumberIntType, &bpe);
    CFNumberRef P = CFNumberCreate(NULL, kCFNumberIntType, &pf);
    const void *vk[4] = { CFSTR("IOSurfaceWidth"), CFSTR("IOSurfaceHeight"),
                          CFSTR("IOSurfaceBytesPerElement"), CFSTR("IOSurfacePixelFormat") };
    const void *vv[4] = { W, H, B, P };
    CFDictionaryRef d = CFDictionaryCreate(NULL, vk, vv, 4,
                                           &kCFTypeDictionaryKeyCallBacks,
                                           &kCFTypeDictionaryValueCallBacks);
    void *dst = (void *)sc(d);
    CFRelease(d); CFRelease(W); CFRelease(H); CFRelease(B); CFRelease(P);
    if (!dst) { IOServiceClose(conn); return "isus: dst failed"; }
    uint32_t did = gid(dst);
    memset(base(dst), 0, 0x4000);

    uint8_t b432[432];
    build432(b432, (uint32_t)sid, did, 0x3000, 0, 64, 64, 64, 64);
    k = IOConnectCallStructMethod(g_raw[0], 1, b432, 432, NULL, NULL);
    uint64_t sum = 0;
    uint8_t *db = (uint8_t *)base(dst);
    size_t row = bpr(dst);
    for (int y = 0; y < 64; y++)
        for (int x = 0; x < 64 * 4; x++) sum += db[(size_t)y * row + x];
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
             "| srcID=0x%x dstID=0x%x sel1=0x%x dst0=%02x%02x%02x%02x sum=0x%llx ",
             (uint32_t)sid, did, k, db[0], db[1], db[2], db[3], (unsigned long long)sum);

    if (m == 1) {
        // Write through the same user VA after create: is the surface a live alias?
        memset(va, 0xCC, 0x4000);
        memset(db, 0, 0x4000);
        k = IOConnectCallStructMethod(g_raw[0], 1, b432, 432, NULL, NULL);
        sum = 0;
        for (int y = 0; y < 64; y++)
            for (int x = 0; x < 64 * 4; x++) sum += db[(size_t)y * row + x];
        snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
                 "| writeCC sel1c=0x%x dst0c=%02x%02x%02x%02x sumc=0x%llx",
                 k, db[0], db[1], db[2], db[3], (unsigned long long)sum);
    } else if (m == 2) {
        // Replace the user mapping with different pages at the same VA.
        munmap(va, 0x4000);
        void *nva = mmap(va, 0x4000, PROT_READ | PROT_WRITE,
                         MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        if (nva == MAP_FAILED) {
            snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "| remap failed");
        } else {
            memset(nva, 0xBB, 0x4000);
            memset(db, 0, 0x4000);
            k = IOConnectCallStructMethod(g_raw[0], 1, b432, 432, NULL, NULL);
            sum = 0;
            for (int y = 0; y < 64; y++)
                for (int x = 0; x < 64 * 4; x++) sum += db[(size_t)y * row + x];
            snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
                     "| remap=0x%llx sel1b=0x%x dst0b=%02x%02x%02x%02x sumb=0x%llx",
                     (unsigned long long)(uintptr_t)nva, k,
                     db[0], db[1], db[2], db[3], (unsigned long long)sum);
        }
    }
    b27_sraw_close(0);
    CFRelease(dst);
    IOServiceClose(conn);
    return g_last;
}

const char *b27_iossurf_keys(void) {
    void *fh = dlopen("/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator", RTLD_LAZY);
    if (!fh) return "keys: no fw";
    void *sym = dlsym(fh, "IOSurfaceAcceleratorCreate");
    Dl_info di;
    if (!sym || !dladdr(sym, &di) || !di.dli_fbase) return "keys: no base";
    uintptr_t base = (uintptr_t)di.dli_fbase;
    const uintptr_t vmbase = 0x286d62000;
    g_last[0] = 0;
    char *p = g_last;
    int shown = 0;
    for (uintptr_t a = 0x2d7e63558; a <= 0x2d7e63cf8; a += 0x20) {
        if (a == 0x2d7e63858) continue;
        CFStringRef s = (CFStringRef)(base + (a - vmbase));
        char buf[128];
        if (CFStringGetCString(s, buf, sizeof buf, kCFStringEncodingUTF8)) {
            snprintf(p, sizeof g_last - (p - g_last), "%s%s", shown ? " | " : "", buf);
            p = g_last + strlen(g_last);
            shown++;
        }
    }
    if (!shown) return "keys: none decoded";
    return g_last;
}


const char *b27_sraw_run(double type, double flags, double scale_fp, double sel, double outsize) {
    return px_run((int)type, (uint64_t)flags, (uint64_t)scale_fp,
                  (int)sel, (size_t)outsize, 0);
}

const char *b27_sraw_post(double type, double flags, double scale_fp,
                          double sel, double outsize) {
    return px_run((int)type, (uint64_t)flags, (uint64_t)scale_fp,
                  (int)sel, (size_t)outsize, 1);
}

// Fixed-format probes for the info/status selectors 5, 6, 10, 11.
const char *b27_sraw_info(double dsel, double outsize) {
    int sel = (int)dsel;
    if (sel != 5 && sel != 6 && sel != 10 && sel != 11) return "info: sel 5/6/10/11";
    if (!g_raw[0]) return "info: open type 0 first";

    static uint8_t in[0x1000];
    static uint8_t out[0x1000];
    memset(in, 0, sizeof in);
    memset(out, 0xAA, sizeof out);
    uint64_t scal[3] = {0, 0, 0};
    uint32_t nscal = 0;
    void *inp = NULL;
    size_t insz = 0;
    size_t olen = (size_t)outsize;
    if (olen > sizeof out) olen = sizeof out;

    if (sel == 6) {
        nscal = 3;
        insz = 0xfa8;
        inp = in;
    } else if (sel == 10) {
        // 24-byte property struct: version 4, two u64 values.
        *(uint32_t *)in = 4;
        insz = 0x18;
        inp = in;
    } else if (sel == 11) {
        nscal = 2;
    }

    uint64_t sout = 0;
    uint32_t socnt = 1;
    kern_return_t k;
    if (sel == 5) {
        k = IOConnectCallScalarMethod(g_raw[0], 5, NULL, 0, &sout, &socnt);
    } else {
        k = IOConnectCallMethod(g_raw[0], sel, nscal ? scal : NULL, nscal,
                                inp, insz, NULL, NULL,
                                olen ? out : NULL, olen ? &olen : NULL);
    }

    char *p = g_last;
    if (sel == 5) {
        snprintf(p, sizeof g_last, "info: sel5 rc=0x%x %s cnt=%u val=0x%llx",
                 k, rcs(k), socnt, (unsigned long long)sout);
        return g_last;
    }
    snprintf(p, sizeof g_last, "info: sel=%d rc=0x%x %s olen=%zu",
             sel, k, rcs(k), olen);
    p = g_last + strlen(g_last);
    int shown = 0;
    for (int i = 0; i < 64 && 8 * (i + 1) <= (int)olen; i++) {
        uint64_t q;
        memcpy(&q, out + 8 * i, 8);
        if (!q && i > 3) continue;
        snprintf(p, sizeof g_last - (p - g_last), " [%d]=0x%llx", i, (unsigned long long)q);
        p = g_last + strlen(g_last);
        if (++shown >= 16) break;
    }
    if (sel == 11 && olen <= 664) {
        snprintf(p, sizeof g_last - (p - g_last), "\nhex:");
        p = g_last + strlen(g_last);
        for (size_t i = 0; i < olen; i++) {
            snprintf(p, sizeof g_last - (p - g_last), "%02x", out[i]);
            p += 2;
        }
        *p = 0;
    }
    return g_last;
}

const char *b27_sraw_last(void) { return g_last; }
