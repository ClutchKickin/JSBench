#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CGColorConversionInfo.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <mach/mach.h>

typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;

typedef IOHIDEventSystemClientRef (*CreateSimpleFn)(void);
typedef IOHIDEventSystemClientRef (*CreatePlainFn)(CFAllocatorRef);
typedef IOHIDEventSystemClientRef (*CreateWithTypeFn)(CFAllocatorRef, int, CFDictionaryRef);
typedef CFArrayRef (*CopyServicesFn)(IOHIDEventSystemClientRef);
typedef void (*ServiceSetPropertyFn)(IOHIDServiceClientRef, CFStringRef, CFTypeRef);
typedef CFTypeRef (*ServiceCopyPropertyFn)(IOHIDServiceClientRef, CFStringRef);
typedef void (*ServiceSetMultipleFn)(IOHIDServiceClientRef, CFDictionaryRef);
typedef void (*ServiceReleaseFn)(IOHIDServiceClientRef);
typedef void (*ClientReleaseFn)(IOHIDEventSystemClientRef);

static void *g_iokit = NULL;
static CreateSimpleFn g_create_simple = NULL;
static CreatePlainFn g_create_plain = NULL;
static CreateWithTypeFn g_create_type = NULL;
static CopyServicesFn g_copy_services = NULL;
static ServiceSetPropertyFn g_service_set_property = NULL;
static ServiceCopyPropertyFn g_service_copy_property = NULL;
static ServiceSetMultipleFn g_service_set_multiple = NULL;
static ServiceSetPropertyFn g_system_set_property = NULL;
static void *g_cf = NULL;
static void (*g_cf_release)(CFTypeRef) = NULL;

static char g_hid_step[256] = "init";
const char *b27_hid_step(void) { return g_hid_step; }

static int hid_load(void) {
    if (g_iokit != NULL) {
        return 1;
    }
    g_iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    if (g_iokit == NULL) {
        return 0;
    }
    g_create_plain = (CreatePlainFn)dlsym(g_iokit, "IOHIDEventSystemClientCreate");
    g_create_simple = (CreateSimpleFn)dlsym(g_iokit, "IOHIDEventSystemClientCreateSimpleClient");
    g_create_type = (CreateWithTypeFn)dlsym(g_iokit, "IOHIDEventSystemClientCreateWithType");
    g_copy_services = (CopyServicesFn)dlsym(g_iokit, "IOHIDEventSystemClientCopyServices");
    g_service_set_property = (ServiceSetPropertyFn)dlsym(g_iokit, "IOHIDServiceClientSetProperty");
    g_service_copy_property = (ServiceCopyPropertyFn)dlsym(g_iokit, "IOHIDServiceClientCopyProperty");
    g_service_set_multiple = (ServiceSetMultipleFn)dlsym(g_iokit, "IOHIDServiceClientSetPropertyMultiple");
    g_system_set_property = (ServiceSetPropertyFn)dlsym(g_iokit, "IOHIDEventSystemClientSetProperty");
    g_cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_NOW);
    g_cf_release = (void (*)(CFTypeRef))dlsym(g_cf, "CFRelease");
    return (g_copy_services != NULL && g_service_set_property != NULL &&
            (g_create_plain != NULL || g_create_simple != NULL || g_create_type != NULL));
}

const char *b27_hid_info(void) {
    static char result[512];
    int loaded = hid_load();
    snprintf(result, sizeof result,
             "loaded=%d createPlain=%d createSimple=%d createType=%d copyServices=%d setProperty=%d last=%s",
             loaded, g_create_plain != NULL, g_create_simple != NULL, g_create_type != NULL,
             g_copy_services != NULL, g_service_set_property != NULL, g_hid_step);
    return result;
}

static CFTypeRef hid_make_value(int mode, double number, const char *text) {
    switch (mode) {
        case 0: {
            int32_t value = (int32_t)number;
            return CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &value);
        }
        case 1: {
            double value = number;
            return CFNumberCreate(kCFAllocatorDefault, kCFNumberDoubleType, &value);
        }
        case 2:
            return CFStringCreateWithCString(kCFAllocatorDefault,
                                             text != NULL ? text : "bench",
                                             kCFStringEncodingUTF8);
        case 3: {
            int length = (int)number;
            if (length < 0) length = 0;
            if (length > 65536) length = 65536;
            uint8_t *bytes = (uint8_t *)calloc((size_t)length + 1, 1);
            memset(bytes, 0x41, (size_t)length);
            CFDataRef data = CFDataCreate(kCFAllocatorDefault, bytes, length);
            free(bytes);
            return data;
        }
        case 4: {
            int count = (int)number;
            if (count < 0) count = 0;
            if (count > 4096) count = 4096;
            CFMutableArrayRef array = CFArrayCreateMutable(kCFAllocatorDefault, count, &kCFTypeArrayCallBacks);
            for (int index = 0; index < count; index++) {
                int32_t value = index;
                CFNumberRef item = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &value);
                CFArrayAppendValue(array, item);
                CFRelease(item);
            }
            return array;
        }
        case 5: {
            CFMutableDictionaryRef dict = CFDictionaryCreateMutable(kCFAllocatorDefault, 2,
                                                                    &kCFTypeDictionaryKeyCallBacks,
                                                                    &kCFTypeDictionaryValueCallBacks);
            CFDictionarySetValue(dict, CFSTR("bench"), CFSTR("value"));
            int32_t value = (int32_t)number;
            CFNumberRef item = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &value);
            CFDictionarySetValue(dict, CFSTR("number"), item);
            CFRelease(item);
            return dict;
        }
        case 6:
            return kCFNull;
        case 7:
            return kCFBooleanTrue;
        default:
            return CFStringCreateWithCString(kCFAllocatorDefault, "bench", kCFStringEncodingUTF8);
    }
}

int b27_hid_set(const char *key, int mode, double number, const char *text) {
    static char last[512];
    if (!hid_load()) {
        return -1;
    }
    IOHIDEventSystemClientRef client = NULL;
    snprintf(g_hid_step, sizeof g_hid_step, "step=create");
    if (g_create_plain != NULL) {
        client = g_create_plain(kCFAllocatorDefault);
    }
    if (client == NULL && g_create_simple != NULL) {
        client = g_create_simple();
    }
    if (client == NULL && g_create_type != NULL) {
        client = g_create_type(kCFAllocatorDefault, 0, NULL);
    }
    if (client == NULL) {
        return -2;
    }
    snprintf(g_hid_step, sizeof g_hid_step, "step=copy-services client=%p", (void *)client);
    CFArrayRef services = g_copy_services(client);
    snprintf(g_hid_step, sizeof g_hid_step, "step=services=%p count=%ld", (void *)services, services ? (long)CFArrayGetCount(services) : -1L);
    if (services == NULL) {
        return -3;
    }
    CFStringRef keyString = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);
    CFTypeRef value = hid_make_value(mode, number, text);
    CFIndex count = CFArrayGetCount(services);
    CFIndex applied = 0;
    for (CFIndex index = 0; index < count; index++) {
        IOHIDServiceClientRef service = (IOHIDServiceClientRef)CFArrayGetValueAtIndex(services, index);
        if (service == NULL) {
            continue;
        }
        snprintf(g_hid_step, sizeof g_hid_step, "step=set idx=%ld service=%p", (long)index, (void *)service);
        g_service_set_property(service, keyString, value);
        applied++;
    }
    snprintf(g_hid_step, sizeof g_hid_step, "done applied=%ld", (long)applied);
    snprintf(last, sizeof last, "services=%ld applied=%ld key=%s mode=%d",
             (long)count, (long)applied, key, mode);
    if (g_cf_release != NULL) {
        if (value != kCFNull && value != kCFBooleanTrue) {
            g_cf_release(value);
        }
        g_cf_release(keyString);
        g_cf_release(services);
        g_cf_release(client);
    }
    return (int)applied;
}

const char *b27_hid_last(void) {
    static char buffer[512];
    snprintf(buffer, sizeof buffer, "hid done");
    return buffer;
}

static IOHIDEventSystemClientRef g_hid_client = NULL;
static CFArrayRef g_hid_services = NULL;

int b27_hid_open(int type) {
    if (!hid_load()) {
        return -1;
    }
    if (g_hid_client != NULL) {
        return 0;
    }
    snprintf(g_hid_step, sizeof g_hid_step, "open type=%d", type);
    if (type == 0 && g_create_plain != NULL) {
        g_hid_client = g_create_plain(kCFAllocatorDefault);
    } else if (type == 0 && g_create_simple != NULL) {
        g_hid_client = g_create_simple();
    } else if (g_create_type != NULL) {
        g_hid_client = g_create_type(kCFAllocatorDefault, type, NULL);
    }
    snprintf(g_hid_step, sizeof g_hid_step, "opened client=%p type=%d", (void *)g_hid_client, type);
    if (g_hid_client == NULL) {
        return -2;
    }
    g_hid_services = g_copy_services(g_hid_client);
    snprintf(g_hid_step, sizeof g_hid_step, "services=%p count=%ld",
             (void *)g_hid_services, g_hid_services ? (long)CFArrayGetCount(g_hid_services) : -1L);
    return g_hid_services != NULL ? 0 : -3;
}

int b27_hid_apply(const char *key, int mode, double number, const char *text) {
    if (!hid_load() || g_hid_client == NULL || g_hid_services == NULL) {
        return -4;
    }
    CFStringRef keyString = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);
    CFTypeRef value = hid_make_value(mode, number, text);
    CFIndex count = CFArrayGetCount(g_hid_services);
    CFIndex applied = 0;
    for (CFIndex index = 0; index < count; index++) {
        IOHIDServiceClientRef service = (IOHIDServiceClientRef)CFArrayGetValueAtIndex(g_hid_services, index);
        if (service == NULL) {
            continue;
        }
        snprintf(g_hid_step, sizeof g_hid_step, "apply idx=%ld service=%p", (long)index, (void *)service);
        g_service_set_property(service, keyString, value);
        applied++;
    }
    snprintf(g_hid_step, sizeof g_hid_step, "apply done=%ld", (long)applied);
    if (g_cf_release != NULL) {
        if (value != kCFNull && value != kCFBooleanTrue) {
            g_cf_release(value);
        }
        g_cf_release(keyString);
    }
    return (int)applied;
}

static int hex_nibble(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static uint8_t *hid_hex_decode(const char *hex, int *out_len) {
    if (hex == NULL || out_len == NULL) return NULL;
    int n = 0;
    for (const char *p = hex; *p; ) {
        while (*p == ' ' || *p == ':' || *p == '-') p++;
        if (!*p) break;
        int hi = hex_nibble((unsigned char)p[0]);
        if (hi < 0) return NULL;
        p++;
        while (*p == ' ' || *p == ':' || *p == '-') p++;
        if (!*p) return NULL;
        int lo = hex_nibble((unsigned char)p[0]);
        if (lo < 0) return NULL;
        p++;
        n++;
    }
    uint8_t *bytes = (uint8_t *)calloc((size_t)n + 1, 1);
    if (bytes == NULL) return NULL;
    int i = 0;
    for (const char *p = hex; *p && i < n; ) {
        while (*p == ' ' || *p == ':' || *p == '-') p++;
        if (!*p) break;
        int hi = hex_nibble((unsigned char)p[0]); p++;
        while (*p == ' ' || *p == ':' || *p == '-') p++;
        int lo = hex_nibble((unsigned char)p[0]); p++;
        bytes[i++] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n;
    return bytes;
}

int b27_hid_apply_hex(const char *key, int index, const char *hex) {
    if (!hid_load() || g_hid_client == NULL || g_hid_services == NULL) {
        return -4;
    }
    int len = 0;
    uint8_t *bytes = hid_hex_decode(hex, &len);
    if (bytes == NULL) {
        snprintf(g_hid_step, sizeof g_hid_step, "hex decode failed");
        return -5;
    }
    CFDataRef data = CFDataCreate(kCFAllocatorDefault, bytes, len);
    free(bytes);
    if (data == NULL) return -6;
    CFStringRef keyString = CFStringCreateWithCString(kCFAllocatorDefault, key,
                                                      kCFStringEncodingUTF8);
    if (keyString == NULL) {
        if (g_cf_release != NULL) g_cf_release(data);
        return -7;
    }
    CFIndex count = CFArrayGetCount(g_hid_services);
    CFIndex applied = 0;
    for (CFIndex i = 0; i < count; i++) {
        if (index >= 0 && i != (CFIndex)index) continue;
        IOHIDServiceClientRef service =
            (IOHIDServiceClientRef)CFArrayGetValueAtIndex(g_hid_services, i);
        if (service == NULL) continue;
        snprintf(g_hid_step, sizeof g_hid_step,
                 "hex-set idx=%ld len=%d key=%s", (long)i, len, key);
        g_service_set_property(service, keyString, data);
        applied++;
    }
    snprintf(g_hid_step, sizeof g_hid_step,
             "hex-set done=%ld len=%d index=%d", (long)applied, len, index);
    if (g_cf_release != NULL) {
        g_cf_release(keyString);
        g_cf_release(data);
    }
    return (int)applied;
}

const char *b27_hid_copy_hex(int index, const char *key) {
    static char result[2048];
    result[0] = 0;
    if (!hid_load() || g_hid_client == NULL || g_hid_services == NULL) {
        snprintf(result, sizeof result, "not-open");
        return result;
    }
    if (g_service_copy_property == NULL) {
        snprintf(result, sizeof result, "no-copy-property");
        return result;
    }
    CFIndex count = CFArrayGetCount(g_hid_services);
    if (index < 0 || (CFIndex)index >= count) {
        snprintf(result, sizeof result, "bad-index=%d count=%ld", index, (long)count);
        return result;
    }
    IOHIDServiceClientRef service =
        (IOHIDServiceClientRef)CFArrayGetValueAtIndex(g_hid_services, (CFIndex)index);
    if (service == NULL) {
        snprintf(result, sizeof result, "null-service");
        return result;
    }
    CFStringRef keyString = CFStringCreateWithCString(kCFAllocatorDefault, key,
                                                      kCFStringEncodingUTF8);
    if (keyString == NULL) {
        snprintf(result, sizeof result, "bad-key");
        return result;
    }
    CFTypeRef value = g_service_copy_property(service, keyString);
    if (value == NULL) {
        snprintf(result, sizeof result, "null idx=%d key=%s", index, key);
    } else {
        CFTypeID tid = CFGetTypeID(value);
        if (tid == CFDataGetTypeID()) {
            CFIndex n = CFDataGetLength((CFDataRef)value);
            const UInt8 *p = CFDataGetBytePtr((CFDataRef)value);
            int used = snprintf(result, sizeof result, "data len=%ld hex=", (long)n);
            CFIndex show = n < 64 ? n : 64;
            for (CFIndex i = 0; i < show && used > 0 && used < (int)sizeof result - 3; i++) {
                used += snprintf(result + used, sizeof result - (size_t)used, "%02x", p[i]);
            }
        } else if (tid == CFNumberGetTypeID()) {
            int32_t x = 0;
            CFNumberGetValue((CFNumberRef)value, kCFNumberSInt32Type, &x);
            snprintf(result, sizeof result, "number=%d", x);
        } else if (tid == CFStringGetTypeID()) {
            char text[256] = {0};
            CFStringGetCString((CFStringRef)value, text, sizeof text, kCFStringEncodingUTF8);
            snprintf(result, sizeof result, "string=%s", text);
        } else {
            snprintf(result, sizeof result, "type=%lu", (unsigned long)tid);
        }
        if (g_cf_release != NULL) g_cf_release(value);
    }
    if (g_cf_release != NULL) g_cf_release(keyString);
    return result;
}

const char *b27_hid_symbols(void) {
    static char out[4096];
    out[0] = 0;
    if (!hid_load()) {
        snprintf(out, sizeof out, "no-iokit");
        return out;
    }
    static const char *names[] = {
        "IOHIDEventSystemClientCreate",
        "IOHIDEventSystemClientCreateWithType",
        "IOHIDEventSystemClientCreateSimpleClient",
        "IOHIDEventSystemClientCopyServices",
        "IOHIDEventSystemClientSetProperty",
        "IOHIDEventSystemClientCopyProperty",
        "IOHIDEventSystemClientRegisterService",
        "IOHIDEventSystemClientCreateService",
        "IOHIDEventSystemClientSetServices",
        "IOHIDEventSystemClientStart",
        "IOHIDEventSystemClientSchedule",
        "IOHIDEventSystemClientSetDispatchQueue",
        "IOHIDEventSystemClientSetMatching",
        "IOHIDEventSystemClientSetServiceNotificationHandler",
        "IOHIDEventSystemClientRegisterEventCallback",
        "IOHIDEventSystemClientActivate",
        "IOHIDServiceClientCreate",
        "IOHIDServiceClientSetProperty",
        "IOHIDServiceClientSetPropertyMultiple",
        "IOHIDServiceClientCopyProperty",
        "IOHIDServiceClientGetRegistryID",
        "IOHIDEventServiceClientCreate",
        "IOHIDEventServiceClientSetProperty",
        "IOHIDDeviceCreate",
        "IOHIDDeviceSetReportDescriptor",
        "IOHIDDeviceOpen",
        "IOHIDDeviceSetReport",
        "IOHIDDeviceGetReport",
        "IOHIDDeviceRegisterInputReportCallback",
        "IOHIDUserDeviceCreate",
        "IOHIDUserDeviceCreateWithProperties",
        "IOHIDUserDeviceHandleReport",
        "IOHIDUserDeviceSetReport",
        "IOHIDUserDeviceGetProperty",
        "IOHIDUserDeviceSetProperty",
        "IOHIDUserDeviceScheduleWithRunLoop",
        "IOHIDUserDeviceUnscheduleFromRunLoop",
        "IOHIDUserDeviceRegisterGetReportCallback",
        "IOHIDUserDeviceRegisterSetReportCallback",
        "IOHIDUserDeviceRegisterInputReportCallback",
        NULL
    };
    size_t used = 0;
    for (int i = 0; names[i] != NULL; i++) {
        if (dlsym(g_iokit, names[i]) == NULL) continue;
        int n = snprintf(out + used, sizeof out - used, "%s%s",
                         used ? "," : "", names[i]);
        if (n < 0 || (size_t)n >= sizeof out - used) break;
        used += (size_t)n;
    }
    if (used == 0) snprintf(out, sizeof out, "none");
    return out;
}

int b27_hid_apply_multi_hex(int index, const char *key, const char *hex) {
    if (!hid_load() || g_hid_services == NULL) {
        return -1;
    }
    if (g_service_set_multiple == NULL) {
        snprintf(g_hid_step, sizeof g_hid_step, "no-set-property-multiple");
        return -2;
    }
    CFIndex count = CFArrayGetCount(g_hid_services);
    if (index < 0 || (CFIndex)index >= count) {
        return -3;
    }
    IOHIDServiceClientRef service =
        (IOHIDServiceClientRef)CFArrayGetValueAtIndex(g_hid_services, (CFIndex)index);
    if (service == NULL) {
        return -4;
    }
    int len = 0;
    uint8_t *bytes = hid_hex_decode(hex, &len);
    if (bytes == NULL) {
        return -5;
    }
    CFDataRef data = CFDataCreate(kCFAllocatorDefault, bytes, len);
    free(bytes);
    if (data == NULL) {
        return -6;
    }
    CFStringRef keyString = CFStringCreateWithCString(kCFAllocatorDefault, key,
                                                      kCFStringEncodingUTF8);
    if (keyString == NULL) {
        if (g_cf_release != NULL) g_cf_release(data);
        return -7;
    }
    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 1,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    if (dict == NULL) {
        if (g_cf_release != NULL) {
            g_cf_release(keyString);
            g_cf_release(data);
        }
        return -8;
    }
    CFDictionarySetValue(dict, keyString, data);
    snprintf(g_hid_step, sizeof g_hid_step,
             "multi-set idx=%d len=%d key=%s", index, len, key);
    g_service_set_multiple(service, dict);
    snprintf(g_hid_step, sizeof g_hid_step,
             "multi-set done idx=%d len=%d", index, len);
    if (g_cf_release != NULL) {
        g_cf_release(dict);
        g_cf_release(keyString);
        g_cf_release(data);
    }
    return 1;
}

typedef uint32_t hid_io_service_t;
typedef uint32_t hid_io_iterator_t;
typedef uint32_t hid_io_object_t;

typedef void *(*HIDDeviceCreateFn)(CFAllocatorRef, hid_io_service_t);
typedef int (*HIDDeviceSetPropertyFn)(void *, CFStringRef, CFTypeRef);
typedef CFTypeRef (*HIDDeviceGetPropertyFn)(void *, CFStringRef);
typedef int (*HIDDeviceOpenFn)(void *, uint32_t);
typedef int (*HIDDeviceSetReportFn)(void *, int, long, const uint8_t *, long);
typedef CFMutableDictionaryRef (*IOServiceMatchingFn)(const char *);
typedef int (*IOServiceGetMatchingServicesFn)(uint32_t, CFDictionaryRef, hid_io_iterator_t *);
typedef hid_io_object_t (*IOIteratorNextFn)(hid_io_iterator_t);
typedef int (*IOObjectReleaseFn)(hid_io_object_t);

static HIDDeviceCreateFn g_dev_create = NULL;
static HIDDeviceSetPropertyFn g_dev_set_property = NULL;
static HIDDeviceGetPropertyFn g_dev_get_property = NULL;
static HIDDeviceOpenFn g_dev_open = NULL;
static HIDDeviceSetReportFn g_dev_set_report = NULL;
static IOServiceMatchingFn g_service_matching = NULL;
static IOServiceGetMatchingServicesFn g_service_get_matching = NULL;
static IOIteratorNextFn g_iterator_next = NULL;
static IOObjectReleaseFn g_object_release = NULL;

static int hid_device_load(void) {
    if (!hid_load()) return 0;
    if (g_dev_create != NULL) return 1;
    g_dev_create = (HIDDeviceCreateFn)dlsym(g_iokit, "IOHIDDeviceCreate");
    g_dev_set_property = (HIDDeviceSetPropertyFn)dlsym(g_iokit, "IOHIDDeviceSetProperty");
    g_dev_get_property = (HIDDeviceGetPropertyFn)dlsym(g_iokit, "IOHIDDeviceGetProperty");
    g_dev_open = (HIDDeviceOpenFn)dlsym(g_iokit, "IOHIDDeviceOpen");
    g_dev_set_report = (HIDDeviceSetReportFn)dlsym(g_iokit, "IOHIDDeviceSetReport");
    g_service_matching = (IOServiceMatchingFn)dlsym(g_iokit, "IOServiceMatching");
    g_service_get_matching = (IOServiceGetMatchingServicesFn)dlsym(g_iokit, "IOServiceGetMatchingServices");
    g_iterator_next = (IOIteratorNextFn)dlsym(g_iokit, "IOIteratorNext");
    g_object_release = (IOObjectReleaseFn)dlsym(g_iokit, "IOObjectRelease");
    return (g_dev_create != NULL && g_dev_set_property != NULL &&
            g_dev_get_property != NULL && g_dev_open != NULL &&
            g_dev_set_report != NULL && g_service_matching != NULL &&
            g_service_get_matching != NULL && g_iterator_next != NULL &&
            g_object_release != NULL);
}

static const char *hid_device_classes[] = {
    "IOHIDDevice",
    "IOHIDEventDriver",
    "AppleSPUHIDDriver",
    "AppleSphinxProxHIDEventDriver",
    "IOHIDEventService",
    NULL
};

static void hid_format_cf(CFTypeRef value, char *buf, size_t size) {
    buf[0] = 0;
    if (value == NULL) {
        snprintf(buf, size, "null");
        return;
    }
    CFTypeID tid = CFGetTypeID(value);
    if (tid == CFDataGetTypeID()) {
        CFIndex n = CFDataGetLength((CFDataRef)value);
        const UInt8 *p = CFDataGetBytePtr((CFDataRef)value);
        int used = snprintf(buf, size, "data[%ld]=", (long)n);
        CFIndex show = n < 24 ? n : 24;
        for (CFIndex i = 0; i < show && used > 0 && used < (int)size - 3; i++) {
            used += snprintf(buf + used, size - (size_t)used, "%02x", p[i]);
        }
    } else if (tid == CFStringGetTypeID()) {
        char text[256] = {0};
        CFStringGetCString((CFStringRef)value, text, sizeof text, kCFStringEncodingUTF8);
        snprintf(buf, size, "string=%s", text);
    } else if (tid == CFNumberGetTypeID()) {
        int32_t x = 0;
        CFNumberGetValue((CFNumberRef)value, kCFNumberSInt32Type, &x);
        snprintf(buf, size, "number=%d", x);
    } else {
        snprintf(buf, size, "type=%lu", (unsigned long)tid);
    }
}

const char *b27_hid_devices(void) {
    static char out[8192];
    size_t used = 0;
    out[0] = 0;
    if (!hid_device_load()) {
        snprintf(out, sizeof out, "no-device-api");
        return out;
    }
    used += (size_t)snprintf(out + used, sizeof out - used,
                             "classes=%s", hid_device_classes[0]);
    int total = 0;
    for (int c = 0; hid_device_classes[c] != NULL && total < 64; c++) {
        CFMutableDictionaryRef match = g_service_matching(hid_device_classes[c]);
        if (match == NULL) continue;
        hid_io_iterator_t it = 0;
        int kr = g_service_get_matching(0, match, &it);
        if (kr != 0 || it == 0) continue;
        hid_io_object_t svc;
        while ((svc = g_iterator_next(it)) != 0 && total < 64) {
            void *dev = g_dev_create(kCFAllocatorDefault, svc);
            if (dev != NULL) {
                CFTypeRef product = g_dev_get_property(dev, CFSTR("Product"));
                CFTypeRef desc = g_dev_get_property(dev, CFSTR("ReportDescriptor"));
                char pbuf[256], dbuf[256];
                hid_format_cf(product, pbuf, sizeof pbuf);
                hid_format_cf(desc, dbuf, sizeof dbuf);
                used += (size_t)snprintf(out + used, sizeof out - used,
                                         "\n[%d] class=%s product=%s desc=%s",
                                         total, hid_device_classes[c], pbuf, dbuf);
                if (product && g_cf_release) g_cf_release(product);
                if (desc && g_cf_release) g_cf_release(desc);
                if (g_cf_release) g_cf_release(dev);
                total++;
            }
            g_object_release(svc);
            if (used > sizeof out - 512) break;
        }
        g_object_release(it);
    }
    if (total == 0) {
        snprintf(out, sizeof out, "no IOHIDDevice services");
    }
    return out;
}

typedef void *(*HIDUserDeviceCreateFn)(CFAllocatorRef, CFDictionaryRef, uint32_t);

const char *b27_hid_user_device(const char *hex) {
    static char out[1024];
    out[0] = 0;
    if (!hid_load()) {
        snprintf(out, sizeof out, "no-iokit");
        return out;
    }
    HIDUserDeviceCreateFn create = (HIDUserDeviceCreateFn)dlsym(
        g_iokit, "IOHIDUserDeviceCreateWithProperties");
    if (create == NULL) {
        snprintf(out, sizeof out, "no-api");
        return out;
    }
    int len = 0;
    uint8_t *bytes = hid_hex_decode(hex, &len);
    if (bytes == NULL) {
        snprintf(out, sizeof out, "bad-hex");
        return out;
    }
    CFDataRef data = CFDataCreate(kCFAllocatorDefault, bytes, len);
    free(bytes);
    if (data == NULL) {
        snprintf(out, sizeof out, "no-data");
        return out;
    }
    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 4,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    if (dict == NULL) {
        if (g_cf_release) g_cf_release(data);
        snprintf(out, sizeof out, "no-dict");
        return out;
    }
    int32_t page = 1, usage = 6;
    CFNumberRef pageNumber = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &page);
    CFNumberRef usageNumber = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &usage);
    CFDictionarySetValue(dict, CFSTR("ReportDescriptor"), data);
    if (pageNumber) CFDictionarySetValue(dict, CFSTR("PrimaryUsagePage"), pageNumber);
    if (usageNumber) CFDictionarySetValue(dict, CFSTR("PrimaryUsage"), usageNumber);
    CFDictionarySetValue(dict, CFSTR("Product"), CFSTR("bench"));
    void *dev = create(kCFAllocatorDefault, dict, 0);
    snprintf(out, sizeof out, "dev=%p len=%d", dev, len);
    if (dev && g_cf_release) g_cf_release(dev);
    if (pageNumber && g_cf_release) g_cf_release(pageNumber);
    if (usageNumber && g_cf_release) g_cf_release(usageNumber);
    if (g_cf_release) {
        g_cf_release(dict);
        g_cf_release(data);
    }
    return out;
}

/*
 * Lower-level virtual-service path.  IOHIDUserDeviceCreateWithProperties is
 * gated by com.apple.developer.hid.virtual.device; the event-system virtual
 * service MIG call is a separate entry point into backboardd.  The server
 * handler skips its entitlement check when the connection type is zero, so a
 * plain IOHIDEventSystemClient is worth testing directly.
 */
typedef uint32_t (*HIDSerializeFn)(CFTypeRef, mach_vm_address_t *);
typedef kern_return_t (*HIDCreateVirtualServiceFn)(mach_port_t, void *, uint32_t, uint64_t *);

static IOHIDEventSystemClientRef g_vsvc_client = NULL;
static uint64_t g_vsvc_ident = 0;

static const char *hid_virtual_service_impl(int mode, const char *hex) {
    static char out[1024];
    out[0] = 0;
    if (!hid_load()) {
        snprintf(out, sizeof out, "no-iokit");
        return out;
    }
    int len = 0;
    uint8_t *bytes = hid_hex_decode(hex, &len);
    if (bytes == NULL) {
        snprintf(out, sizeof out, "bad-hex");
        return out;
    }
    CFDataRef data = CFDataCreate(kCFAllocatorDefault, bytes, len);
    free(bytes);
    if (data == NULL) {
        snprintf(out, sizeof out, "no-data");
        return out;
    }
    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 6,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    if (dict == NULL) {
        if (g_cf_release) g_cf_release(data);
        snprintf(out, sizeof out, "no-dict");
        return out;
    }
    int32_t page = 1, usage = 6;
    CFNumberRef pageNumber = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &page);
    CFNumberRef usageNumber = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &usage);
    CFDictionarySetValue(dict, CFSTR("ReportDescriptor"), data);
    CFDictionarySetValue(dict, CFSTR("Product"), CFSTR("bench-vsvc"));
    CFDictionarySetValue(dict, CFSTR("Transport"), CFSTR("Virtual"));
    if (pageNumber) CFDictionarySetValue(dict, CFSTR("PrimaryUsagePage"), pageNumber);
    if (usageNumber) CFDictionarySetValue(dict, CFSTR("PrimaryUsage"), usageNumber);

    HIDSerializeFn serialize = (HIDSerializeFn)dlsym(g_iokit, "_IOHIDSerialize");
    HIDCreateVirtualServiceFn create = (HIDCreateVirtualServiceFn)dlsym(
        g_iokit, "io_hideventsystem_create_virtual_service");
    IOHIDEventSystemClientRef client = NULL;
    if (mode == 0 && g_create_plain != NULL) {
        client = g_create_plain(kCFAllocatorDefault);
    } else if (mode == -1 && g_create_simple != NULL) {
        client = g_create_simple();
    } else if (mode > 0 && g_create_type != NULL) {
        client = g_create_type(kCFAllocatorDefault, mode, NULL);
    }
    if (serialize == NULL || create == NULL || client == NULL) {
        snprintf(out, sizeof out, "mode=%d api=%d/%d/%d",
                 mode, serialize != NULL, create != NULL, client != NULL);
        if (client && g_cf_release) g_cf_release(client);
        if (pageNumber && g_cf_release) g_cf_release(pageNumber);
        if (usageNumber && g_cf_release) g_cf_release(usageNumber);
        if (g_cf_release) {
            g_cf_release(dict);
            g_cf_release(data);
        }
        return out;
    }

    mach_port_t port = 0;
    memcpy(&port, (const char *)client + 0x20, sizeof port);
    mach_vm_address_t buffer = 0;
    uint32_t serialized = serialize(dict, &buffer);
    uint64_t ident = 0;
    kern_return_t kr = create(port, (void *)buffer, serialized, &ident);
    int keep = (kr == 0 && ident != 0);
    if (keep) {
        if (g_vsvc_client && g_cf_release) g_cf_release(g_vsvc_client);
        g_vsvc_client = client;
        g_vsvc_ident = ident;
    }
    snprintf(out, sizeof out, "mode=%d port=0x%x ser=%u create=0x%x id=0x%llx keep=%d",
             mode, port, serialized, kr, ident, keep);
    if (g_cf_release) {
        if (!keep) g_cf_release(client);
        if (pageNumber) g_cf_release(pageNumber);
        if (usageNumber) g_cf_release(usageNumber);
        g_cf_release(dict);
        g_cf_release(data);
    }
    return out;
}

const char *b27_hid_virtual_service(const char *hex) {
    return hid_virtual_service_impl(0, hex);
}

const char *b27_hid_virtual_service_mode(int mode, const char *hex) {
    return hid_virtual_service_impl(mode, hex);
}

const char *b27_hid_system_set_hex(const char *key, const char *hex) {
    static char out[1024];
    out[0] = 0;
    if (!hid_load()) {
        snprintf(out, sizeof out, "no-iokit");
        return out;
    }
    if (g_system_set_property == NULL || g_create_plain == NULL) {
        snprintf(out, sizeof out, "no-system-setter");
        return out;
    }
    int len = 0;
    uint8_t *bytes = hid_hex_decode(hex, &len);
    if (bytes == NULL) {
        snprintf(out, sizeof out, "bad-hex");
        return out;
    }
    CFDataRef data = CFDataCreate(kCFAllocatorDefault, bytes, len);
    free(bytes);
    if (data == NULL) {
        snprintf(out, sizeof out, "no-data");
        return out;
    }
    CFStringRef keyString = CFStringCreateWithCString(kCFAllocatorDefault, key,
                                                      kCFStringEncodingUTF8);
    if (keyString == NULL) {
        if (g_cf_release) g_cf_release(data);
        snprintf(out, sizeof out, "bad-key");
        return out;
    }
    IOHIDEventSystemClientRef client = g_create_plain(kCFAllocatorDefault);
    if (client == NULL) {
        if (g_cf_release) {
            g_cf_release(keyString);
            g_cf_release(data);
        }
        snprintf(out, sizeof out, "no-client");
        return out;
    }
    snprintf(g_hid_step, sizeof g_hid_step, "system-set key=%s len=%d", key, len);
    g_system_set_property((IOHIDServiceClientRef)client, keyString, data);
    snprintf(out, sizeof out, "system-set key=%s len=%d", key, len);
    if (g_cf_release) {
        g_cf_release(client);
        g_cf_release(keyString);
        g_cf_release(data);
    }
    return out;
}

const char *b27_hid_device_report(int index, int reportID, int length) {
    static char out[1024];
    out[0] = 0;
    if (!hid_device_load()) {
        snprintf(out, sizeof out, "no-device-api");
        return out;
    }
    if (length < 1) length = 1;
    if (length > 64) length = 64;
    uint8_t report[64];
    memset(report, 0, sizeof report);
    report[0] = (uint8_t)reportID;
    if (length > 1) report[1] = (uint8_t)(reportID >> 8);
    int total = 0;
    for (int c = 0; hid_device_classes[c] != NULL; c++) {
        CFMutableDictionaryRef match = g_service_matching(hid_device_classes[c]);
        if (match == NULL) continue;
        hid_io_iterator_t it = 0;
        int kr = g_service_get_matching(0, match, &it);
        if (kr != 0 || it == 0) continue;
        hid_io_object_t svc;
        while ((svc = g_iterator_next(it)) != 0) {
            void *dev = g_dev_create(kCFAllocatorDefault, svc);
            if (dev == NULL) {
                g_object_release(svc);
                continue;
            }
            if (total == index) {
                int opened = g_dev_open ? g_dev_open(dev, 0) : -1;
                int feature = g_dev_set_report ? g_dev_set_report(dev, 2, reportID, report, length) : -1;
                int output = g_dev_set_report ? g_dev_set_report(dev, 1, reportID, report, length) : -1;
                snprintf(out, sizeof out,
                         "idx=%d class=%s open=0x%x feature=0x%x output=0x%x id=%d len=%d",
                         index, hid_device_classes[c], opened, feature, output, reportID, length);
                if (g_cf_release) g_cf_release(dev);
                g_object_release(svc);
                g_object_release(it);
                return out;
            }
            total++;
            if (g_cf_release) g_cf_release(dev);
            g_object_release(svc);
        }
        g_object_release(it);
    }
    snprintf(out, sizeof out, "index=%d count=%d", index, total);
    return out;
}

const char *b27_hid_device_setdesc(int index, const char *hex) {
    static char out[2048];
    out[0] = 0;
    if (!hid_device_load()) {
        snprintf(out, sizeof out, "no-device-api");
        return out;
    }
    int len = 0;
    uint8_t *bytes = hid_hex_decode(hex, &len);
    if (bytes == NULL) {
        snprintf(out, sizeof out, "bad-hex");
        return out;
    }
    CFDataRef data = CFDataCreate(kCFAllocatorDefault, bytes, len);
    free(bytes);
    if (data == NULL) {
        snprintf(out, sizeof out, "no-data");
        return out;
    }
    CFStringRef key = CFSTR("ReportDescriptor");
    int total = 0;
    for (int c = 0; hid_device_classes[c] != NULL; c++) {
        CFMutableDictionaryRef match = g_service_matching(hid_device_classes[c]);
        if (match == NULL) continue;
        hid_io_iterator_t it = 0;
        int kr = g_service_get_matching(0, match, &it);
        if (kr != 0 || it == 0) continue;
        hid_io_object_t svc;
        while ((svc = g_iterator_next(it)) != 0) {
            void *dev = g_dev_create(kCFAllocatorDefault, svc);
            if (dev == NULL) {
                g_object_release(svc);
                continue;
            }
            if (total == index) {
                char before[256], after[256], product[256];
                CFTypeRef prod = g_dev_get_property(dev, CFSTR("Product"));
                CFTypeRef b = g_dev_get_property(dev, key);
                hid_format_cf(prod, product, sizeof product);
                hid_format_cf(b, before, sizeof before);
                int opened = g_dev_open ? g_dev_open(dev, 0) : -1;
                int set = g_dev_set_property(dev, key, data);
                CFTypeRef a = g_dev_get_property(dev, key);
                hid_format_cf(a, after, sizeof after);
                snprintf(out, sizeof out,
                         "idx=%d class=%s product=%s open=0x%x set=%d before=%s after=%s",
                         index, hid_device_classes[c], product, opened, set, before, after);
                if (prod && g_cf_release) g_cf_release(prod);
                if (b && g_cf_release) g_cf_release(b);
                if (a && g_cf_release) g_cf_release(a);
                if (g_cf_release) g_cf_release(dev);
                g_object_release(svc);
                g_object_release(it);
                if (g_cf_release) g_cf_release(data);
                return out;
            }
            total++;
            if (g_cf_release) g_cf_release(dev);
            g_object_release(svc);
        }
        g_object_release(it);
    }
    snprintf(out, sizeof out, "index=%d count=%d", index, total);
    if (g_cf_release) g_cf_release(data);
    return out;
}

/*
 * Force a calibrated CMYK -> sRGB conversion in the current process.  The
 * public CGColorConversionInfo API allocates the ColorSync transform/CMM state
 * lazily; converting a buffer makes it run the conversion path that the
 * QuickLook page-bitmap draw uses.
 */
const char *b27_cmm_convert(void) {
    CGColorSpaceRef cmyk = CGColorSpaceCreateWithName(kCGColorSpaceGenericCMYK);
    CGColorSpaceRef rgb = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    if (cmyk == NULL || rgb == NULL) {
        if (cmyk) CFRelease(cmyk);
        if (rgb) CFRelease(rgb);
        return "no-space";
    }
    CGColorConversionInfoRef info = CGColorConversionInfoCreate(cmyk, rgb);
    if (info == NULL) {
        CFRelease(cmyk);
        CFRelease(rgb);
        return "no-info";
    }
    size_t w = 128, h = 128;
    uint8_t *src = (uint8_t *)calloc(w * h * 4, 1);
    uint8_t *dst = (uint8_t *)calloc(w * h * 4, 1);
    if (src == NULL || dst == NULL) {
        free(src);
        free(dst);
        CFRelease(info);
        CFRelease(cmyk);
        CFRelease(rgb);
        return "no-mem";
    }
    for (size_t i = 0; i < w * h * 4; i++) {
        src[i] = (uint8_t)(i * 37u + 11u);
    }
    CGColorBufferFormat sf;
    memset(&sf, 0, sizeof sf);
    sf.bitmapInfo = (CGBitmapInfo)kCGImageAlphaNone;
    sf.bitsPerComponent = 8;
    sf.bitsPerPixel = 32;
    sf.bytesPerRow = w * 4;
    CGColorBufferFormat df;
    memset(&df, 0, sizeof df);
    df.bitmapInfo = (CGBitmapInfo)kCGImageAlphaNoneSkipLast;
    df.bitsPerComponent = 8;
    df.bitsPerPixel = 32;
    df.bytesPerRow = w * 4;
    bool ok = CGColorConversionInfoConvertData(info, w, h, dst, df, src, sf, NULL);
    free(src);
    free(dst);
    CFRelease(info);
    CFRelease(cmyk);
    CFRelease(rgb);
    return ok ? "converted" : "convert-failed";
}
