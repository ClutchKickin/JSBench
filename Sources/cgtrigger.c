// cgtrigger.c — renders a PDF through the native CoreGraphics path to test
// CVE-2026-86950 applicability on this build. The califio trigger embeds a
// TrueType font whose glyph coordinates overflow int32 after the x4096
// fixed-point conversion; on a vulnerable build the anti-aliased rasterizer's
// coverage buffer is allocated undersized and the draw faults inside
// aa_cache_render. On a fixed build it renders cleanly.
//
// mode 0: direct draw (CGContextDrawPDFPage) — the op_Tj -> draw_glyphs path
// mode 1: ImageIO thumbnail (CGImageSourceCreateThumbnailAtIndex) — the
//         delivery-shaped path (what a messenger's preview generator runs)
//
// Both paths appear in the califio crash backtrace; a fault in either means
// the build is vulnerable. The guard catches the userspace fault.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <ImageIO/ImageIO.h>

static const char *cgtr_last = "cgtrigger: idle";

static CFURLRef url_for(const char *path) {
    CFStringRef s = CFStringCreateWithCString(NULL, path, kCFStringEncodingUTF8);
    CFURLRef u = CFURLCreateWithFileSystemPath(NULL, s, kCFURLPOSIXPathStyle, false);
    CFRelease(s);
    return u;
}

static const char *cgtr_direct(const char *path) {
    static char out[256];
    CFURLRef u = url_for(path);
    if (!u) return "cgtrigger: url failed";
    CGPDFDocumentRef doc = CGPDFDocumentCreateWithURL(u);
    CFRelease(u);
    if (!doc) return "cgtrigger: document create failed";
    size_t np = CGPDFDocumentGetNumberOfPages(doc);
    if (np < 1) { CGPDFDocumentRelease(doc); return "cgtrigger: no pages"; }
    CGPDFPageRef page = CGPDFDocumentGetPage(doc, 1);
    CGContextRef ctx = CGBitmapContextCreate(NULL, 512, 512, 8, 2048,
                                             CGColorSpaceCreateDeviceRGB(),
                                             kCGImageAlphaPremultipliedLast);
    if (!ctx) { CGPDFDocumentRelease(doc); return "cgtrigger: no bitmap ctx"; }
    CGContextSetRGBFillColor(ctx, 1, 1, 1, 1);
    CGContextFillRect(ctx, CGRectMake(0, 0, 512, 512));
    CGContextSetShouldSmoothFonts(ctx, false);
    /* the trigger needs glyph bitmaps; scale the page up so the rasterizer
     * allocates per-glyph coverage buffers */
    CGRect box = CGPDFPageGetBoxRect(page, kCGPDFMediaBox);
    double s = 512.0 / (box.size.width > 1 ? box.size.width : 100);
    CGContextScaleCTM(ctx, s, s);
    CGContextDrawPDFPage(ctx, page);
    const char *r = "cgtrigger: direct draw completed (no fault)";
    snprintf(out, sizeof out, "%s pages=%zu", r, np);
    CGContextRelease(ctx);
    CGPDFDocumentRelease(doc);
    return out;
}

/* the califio harness verbatim: 256 px max, FromImageAlways */
static const char *cgtr_thumb256(const char *path) {
    static char out[256];
    CFURLRef u = url_for(path);
    if (!u) return "cgtrigger: url failed";
    CGImageSourceRef src = CGImageSourceCreateWithURL(u, NULL);
    CFRelease(u);
    if (!src) return "cgtrigger: image source failed";
    int sz = 256;
    const void *keys[] = { kCGImageSourceCreateThumbnailFromImageAlways,
                           kCGImageSourceThumbnailMaxPixelSize };
    const void *vals[] = { kCFBooleanTrue,
                           CFNumberCreate(NULL, kCFNumberIntType, &sz) };
    CFDictionaryRef opts = CFDictionaryCreate(NULL, keys, vals, 2,
                                              &kCFTypeDictionaryKeyCallBacks,
                                              &kCFTypeDictionaryValueCallBacks);
    CGImageRef img = CGImageSourceCreateThumbnailAtIndex(src, 0, opts);
    CFRelease(opts);
    if (img) {
        size_t w = CGImageGetWidth(img), h = CGImageGetHeight(img);
        CGImageRelease(img);
        snprintf(out, sizeof out, "cgtrigger: 256px thumbnail SURVIVED %zux%zu", w, h);
    } else {
        snprintf(out, sizeof out, "cgtrigger: 256px thumbnail NULL (parse rejected)");
    }
    CFRelease(src);
    return out;
}

static const char *cgtr_thumbnail(const char *path) {
    static char out[256];
    CFURLRef u = url_for(path);
    if (!u) return "cgtrigger: url failed";
    CGImageSourceRef src = CGImageSourceCreateWithURL(u, NULL);
    CFRelease(u);
    if (!src) return "cgtrigger: image source failed";
    CFStringRef uti = CGImageSourceGetType(src);
    (void)uti;
    CGImageRef img = CGImageSourceCreateThumbnailAtIndex(src, 0, NULL);
    if (img) {
        size_t w = CGImageGetWidth(img), h = CGImageGetHeight(img);
        CGImageRelease(img);
        snprintf(out, sizeof out, "cgtrigger: thumbnail ok %zux%zu", w, h);
    } else {
        snprintf(out, sizeof out, "cgtrigger: thumbnail NULL (parse rejected)");
    }
    CFRelease(src);
    return out;
}

const char *b27_cgtrigger_run(const char *b64, double mode) {
    /* b64 = the trigger PDF; decode and write to the app's tmp dir */
    static char path[512];
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !tmp[0]) tmp = "/var/tmp";
    snprintf(path, sizeof path, "%s/trigger.pdf", tmp);
    size_t bl = strlen(b64);
    uint8_t *buf = malloc(bl / 4 * 3 + 16);
    size_t n = 0;
    static const char *e = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int v = 0, vb = 0;
    for (size_t i = 0; i < bl; i++) {
        const char *p = strchr(e, b64[i]);
        if (!p || b64[i] == '=') break;
        v = (v << 6) | (int)(p - e);
        vb += 6;
        if (vb >= 8) { vb -= 8; buf[n++] = (uint8_t)((v >> vb) & 0xff); }
    }
    FILE *f = fopen(path, "wb");
    if (!f) { free(buf); return "cgtrigger: file write failed"; }
    fwrite(buf, 1, n, f);
    fclose(f);
    free(buf);
    static char out[256];
    snprintf(out, sizeof out, "written %zu bytes to %s", n, path);
    cgtr_last = out;

    if (mode < 0.5) {
        cgtr_last = cgtr_direct(path);
    } else if (mode < 1.5) {
        cgtr_last = cgtr_thumbnail(path);
    } else {
        cgtr_last = cgtr_thumb256(path);
    }
    return cgtr_last;
}

const char *b27_cgtrigger_last(void) { return cgtr_last; }
