// XPCStream.c — server side of the CoreMedia byte-stream endpoint flow.
//
// The daemon becomes a client of our process: we publish an XPC listener, answer its ping and
// memory-origin handshake, and ask formatreader to build a reader over our stream. Every event is
// appended to a global log so the JS side can watch the exchange.


#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <xpc/xpc.h>

int b27_guard_run(void (*body)(void *), void *context);
static xpc_object_t b27_send_sync(xpc_connection_t connection, xpc_object_t message, double timeout);


#define B27_LOG_SIZE (64 * 1024)

static char g_stream_log[B27_LOG_SIZE];
static size_t g_stream_used = 0;
static xpc_connection_t g_listener = NULL;
static xpc_connection_t g_service = NULL;
static dispatch_queue_t g_queue = NULL;
static int64_t g_token = 0;
static char g_service_name[256] = "com.apple.coremedia.mediaplaybackd.formatreader.xpc";

static void slog(const char *fmt, ...) {
    if (g_stream_used >= B27_LOG_SIZE - 512) return;
    va_list args;
    va_start(args, fmt);
    int wrote = vsnprintf(g_stream_log + g_stream_used, B27_LOG_SIZE - g_stream_used, fmt, args);
    va_end(args);
    if (wrote > 0) g_stream_used += (size_t)wrote;
    if (g_stream_used < B27_LOG_SIZE - 1) {
        g_stream_log[g_stream_used++] = '\n';
        g_stream_log[g_stream_used] = 0;
    }
}

static char *op_text(uint64_t op, char *buffer) {
    buffer[0] = (char)((op >> 24) & 0xFF);
    buffer[1] = (char)((op >> 16) & 0xFF);
    buffer[2] = (char)((op >> 8) & 0xFF);
    buffer[3] = (char)(op & 0xFF);
    buffer[4] = 0;
    for (int i = 0; i < 4; i++) {
        if (buffer[i] < 32 || buffer[i] > 126) buffer[i] = '?';
    }
    return buffer;
}


static pid_t g_daemon_pid = 0;
static uint32_t g_daemon_pidversion = 1;
static void *g_memory_origin = NULL;
static xpc_object_t g_details = NULL;
static void *g_byte_stream = NULL;
static const uint8_t *g_payload = NULL;
static int g_payload_len = 0;
static char g_details_text[1024];
static int32_t g_details_rc = -9999;
static int g_details_step = 3;
static char g_file_path[1024];
static int g_details_quiet = 0;
static char g_reply_text[4096];
static uint64_t g_last_object_id = 0;
static char g_object_id_text[32];

static void *b27_lib(const char *path) {
    static void *handles[4] = {0, 0, 0, 0};
    static const char *paths[4] = {
        "/System/Library/Frameworks/CoreMedia.framework/CoreMedia",
        "/System/Library/Frameworks/MediaToolbox.framework/MediaToolbox",
        NULL, NULL};
    for (int i = 0; i < 2; i++) {
        if (paths[i] && strcmp(paths[i], path) == 0) {
            if (!handles[i]) handles[i] = dlopen(path, RTLD_NOW);
            return handles[i];
        }
    }
    return dlopen(path, RTLD_NOW);
}

/* MediaToolbox keeps the server functions as local symbols, so resolve the image slide
   through an exported symbol and add it to the static address from the 27.0.1 cache. */
static void *b27_coremedia_local(const char *anchorName, uint64_t anchorVaddr, uint64_t targetVaddr) {
    void *handle = b27_lib("/System/Library/Frameworks/CoreMedia.framework/CoreMedia");
    if (!handle) return NULL;
    void *anchor = dlsym(handle, anchorName);
    if (!anchor) return NULL;
    intptr_t slide = (intptr_t)anchor - (intptr_t)anchorVaddr;
    return (void *)((intptr_t)targetVaddr + slide);
}

static void *b27_local_symbol(const char *anchorName, uint64_t anchorVaddr, uint64_t targetVaddr) {
    void *handle = b27_lib("/System/Library/Frameworks/MediaToolbox.framework/MediaToolbox");
    if (!handle) return NULL;
    void *anchor = dlsym(handle, anchorName);
    if (!anchor) return NULL;
    intptr_t slide = (intptr_t)anchor - (intptr_t)anchorVaddr;
    return (void *)((intptr_t)targetVaddr + slide);
}

static void b27_details_body(void *context) {
    (void)context;
    g_details_rc = -1;
    g_details_text[0] = 0;
    if (!g_memory_origin && g_details_step < 10) { snprintf(g_details_text, sizeof g_details_text, "no memory origin"); return; }
    if (g_daemon_pid <= 0) { snprintf(g_details_text, sizeof g_details_text, "no daemon pid"); return; }

    slog("details: begin pid=%d pidver=%u step=%d", (int)g_daemon_pid, (unsigned)g_daemon_pidversion, g_details_step);
    void *cm = b27_lib("/System/Library/Frameworks/CoreMedia.framework/CoreMedia");
    if (!cm) { snprintf(g_details_text, sizeof g_details_text, "no CoreMedia"); return; }

    typedef void *(*CreateCFDataFn)(void *, const uint8_t *, long);
    CreateCFDataFn makeData = (CreateCFDataFn)dlsym(
        b27_lib("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"),
        "CFDataCreate");
    typedef int32_t (*CreateStreamFn)(void *, int32_t, void *, void **);
    CreateStreamFn createStream = (CreateStreamFn)dlsym(cm, "FigByteStreamCreateWithCFData");
    if (!createStream) { snprintf(g_details_text, sizeof g_details_text, "no stream ctor"); return; }
    if (!makeData) { snprintf(g_details_text, sizeof g_details_text, "no CFDataCreate"); return; }

    typedef void *(*GetDefaultAllocFn)(void);
    GetDefaultAllocFn getDefault = (GetDefaultAllocFn)dlsym(
        b27_lib("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"),
        "CFAllocatorGetDefault");
    void *allocator = getDefault ? getDefault() : NULL;
    typedef void *(*MakeURLFn)(void *, const unsigned char *, long, int);
    MakeURLFn makeURL = (MakeURLFn)dlsym(
        b27_lib("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"),
        "CFURLCreateFromFileSystemRepresentation");
    typedef void (*ReleaseFn)(void *);
    ReleaseFn release = (ReleaseFn)dlsym(
        b27_lib("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"),
        "CFRelease");

    void *stream = NULL;
    if (g_details_step >= 30) {
        if (!g_file_path[0]) { snprintf(g_details_text, sizeof g_details_text, "no file path"); return; }
        typedef int32_t (*CreateForFileFn)(void *, void *, void *, int32_t, void **);
        CreateForFileFn createFile = (CreateForFileFn)b27_coremedia_local(
            "FigByteStreamCreateForFile", 0x18ee203ccull, 0x18ef8d2fcull);
        if (!createFile) { snprintf(g_details_text, sizeof g_details_text, "no cm stream ctor"); return; }
        void *url = makeURL ? makeURL(allocator, (const unsigned char *)g_file_path,
                                      (long)strlen(g_file_path), 0) : NULL;
        if (!url) { snprintf(g_details_text, sizeof g_details_text, "no url"); return; }
        slog("details: calling CMByteStreamCreateForFileURLWithOptions %s", g_file_path);
        int32_t fileRc = createFile(allocator, url, NULL, 0, &stream);
        slog("details: file stream rc=%d stream=%p", fileRc, stream);
        if (release) release(url);
        if (fileRc != 0 || !stream) {
            snprintf(g_details_text, sizeof g_details_text, "file stream rc=%d", fileRc);
            return;
        }
        if (g_details_step == 30) {
            snprintf(g_details_text, sizeof g_details_text, "file stream ok ptr=%p", stream);
            return;
        }
        goto stream_ready;
    }

    void *data = makeData(NULL, g_payload, (long)g_payload_len);
    if (!data) { snprintf(g_details_text, sizeof g_details_text, "no CFData"); return; }
    slog("details: calling FigByteStreamCreateWithCFData");
    int32_t streamRc = createStream(data, 0, NULL, &stream);
    slog("details: stream rc=%d stream=%p", streamRc, stream);
    if (g_details_step < 2) { snprintf(g_details_text, sizeof g_details_text, "step1 stream rc=%d", streamRc); return; }
    if (streamRc != 0 || !stream) {
        snprintf(g_details_text, sizeof g_details_text, "stream rc=%d", streamRc);
        return;
    }
    g_byte_stream = stream;
stream_ready:
    typedef int32_t (*StartFn)(void);
    StartFn start = (StartFn)b27_local_symbol("FigAudioSessionCreateWithCMSessionAndMXSession",
                                              0x196ff6088ull, 0x196d4af24ull);
    slog("details: calling server start %p", (void *)start);
    int32_t startRc = start ? start() : -12345;
    slog("details: start rc=%d", startRc);
    if (g_details_step < 3) { snprintf(g_details_text, sizeof g_details_text, "step2 start rc=%d", startRc); return; }
    if (!start) {
        /* fall back to the other known exported anchor */
        start = (StartFn)b27_local_symbol("FigSimpleRenderPipelineCreateWithCallback",
                                          0x196dc7a0cull, 0x196d4af24ull);
        startRc = start ? start() : -12346;
    }

    typedef int32_t (*DetailsFn)(int32_t, uint32_t, void *, void *, xpc_object_t *);
    DetailsFn details = (DetailsFn)b27_local_symbol("FigSimpleRenderPipelineCreateWithCallback",
                                                    0x196dc7a0cull, 0x197262008ull);
    if (!details) { snprintf(g_details_text, sizeof g_details_text, "no details symbol"); return; }
    xpc_object_t out = NULL;
    uint32_t pidversion = g_daemon_pidversion;
    void *origin = g_memory_origin;
    if (g_details_step >= 10) {
        origin = NULL;
        pidversion = (uint32_t)(g_details_step - 10);
    }
    if (g_details_step >= 20 && g_details_step < 30) {
        /* corrected model: (name CFString, pid, allocator, stream, out) */
        typedef void *(*CreateStringFn)(void *, const char *, unsigned);
        CreateStringFn makeString = (CreateStringFn)dlsym(
            b27_lib("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"),
            "CFStringCreateWithCString");
        void *name = makeString ? makeString(allocator, "FigByteStreamServer", 0x08000100) : NULL;
        slog("details: corrected call name=%p pid=%d allocator=%p", name, (int)g_daemon_pid, allocator);
        typedef int32_t (*CorrectedFn)(void *, int64_t, void *, void *, xpc_object_t *);
        void *first = name;
        void *third = allocator;
        if (g_details_step == 21) {
            first = g_memory_origin;
            third = allocator;
        } else if (g_details_step == 22) {
            first = name;
            third = g_memory_origin;
        } else if (g_details_step == 23) {
            first = g_memory_origin;
            third = g_memory_origin;
        }
        slog("details: corrected step=%d first=%p third=%p", g_details_step, first, third);
        int32_t corrected = ((CorrectedFn)details)(first, (int64_t)g_daemon_pid, third, stream, &out);
        g_details_rc = corrected;
        if (corrected == 0 && out) {
            g_details = out;
            if (!g_details_quiet) {
                char *desc = xpc_copy_description(out);
                snprintf(g_details_text, sizeof g_details_text, "rc=0 corrected %s", desc ? desc : "");
                if (desc) free(desc);
            } else {
                snprintf(g_details_text, sizeof g_details_text, "ok");
            }
        } else {
            snprintf(g_details_text, sizeof g_details_text, "corrected rc=%d out=%d", corrected, out != NULL);
        }
        return;
    }
    slog("details: calling entries pid=%d pidver=%u origin=%p", (int)g_daemon_pid, (unsigned)pidversion, origin);
    int32_t rc = -1;
    if (g_details_step >= 100) {
        /* permutation mode: 0=pid(int), 1=pidver(int), 2=origin(ptr), 3=stream(ptr) */
        static const int perms[12][4] = {
            {3, 1, 2, 0}, {3, 0, 2, 1}, {3, 2, 1, 0}, {3, 2, 0, 1},
            {2, 1, 3, 0}, {2, 0, 3, 1}, {1, 0, 2, 3}, {0, 1, 2, 3},
            {3, 0, 1, 2}, {3, 1, 0, 2}, {2, 3, 1, 0}, {2, 3, 0, 1}};
        int index = g_details_step - 100;
        if (index < 0 || index > 11) index = 0;
        uint64_t args[4];
        for (int slot = 0; slot < 4; slot++) {
            int source = perms[index][slot];
            if (source == 0) args[slot] = (uint64_t)(uintptr_t)(int32_t)g_daemon_pid;
            else if (source == 1) args[slot] = (uint64_t)pidversion;
            else if (source == 2) args[slot] = (uint64_t)(uintptr_t)origin;
            else args[slot] = (uint64_t)(uintptr_t)stream;
        }
        slog("details: perm %d args %llx %llx %llx %llx", index,
             (unsigned long long)args[0], (unsigned long long)args[1],
             (unsigned long long)args[2], (unsigned long long)args[3]);
        rc = details((int32_t)args[0], (uint32_t)args[1], (void *)args[2], (void *)args[3], &out);
    } else {
        rc = details((int32_t)g_daemon_pid, pidversion, origin, stream, &out);
    }
    g_details_rc = rc;
    if (rc == 0 && out) {
        g_details = out;
        if (!g_details_quiet) {
            char *desc = xpc_copy_description(out);
            snprintf(g_details_text, sizeof g_details_text, "rc=0 startRc=%d %s", startRc, desc ? desc : "");
            if (desc) free(desc);
        } else {
            snprintf(g_details_text, sizeof g_details_text, "ok");
        }
    } else {
        snprintf(g_details_text, sizeof g_details_text, "rc=%d startRc=%d out=%d", rc, startRc, out != NULL);
    }
}

void b27_stream_details(uint32_t pidversion, const uint8_t *payload, int len, int step) {
    g_details_step = step;
    g_daemon_pidversion = pidversion;
    g_payload = payload;
    g_payload_len = len;
    g_details_rc = -9999;
    if (b27_guard_run(b27_details_body, NULL) != 0) {
        snprintf(g_details_text, sizeof g_details_text, "guard fault");
    }
}

const char *b27_stream_details_text(void) {
    return g_details_text;
}

int b27_stream_details_rc(void) {
    return (int)g_details_rc;
}

int b27_stream_send_details(void) {
    if (!g_details) { slog("send: no details"); return -1; }
    if (!g_service) { slog("send: no service"); return -2; }
    for (int attempt = 0; attempt < 3 && g_token == 0; attempt++) {
        xpc_object_t ping = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_uint64(ping, ".Operation", 0x2e706e67);
        xpc_dictionary_set_string(ping, ".ProcessName", "jsbench");
        xpc_dictionary_set_uint64(ping, ".IsDaemon", 0);
        xpc_object_t pingReply = b27_send_sync(g_service, ping, 6.0);
        if (pingReply && xpc_get_type(pingReply) == XPC_TYPE_DICTIONARY) {
            g_token = xpc_dictionary_get_int64(pingReply, ".Token");
            slog("send: ping attempt %d token=%lld", attempt, (long long)g_token);
        } else {
            slog("send: ping attempt %d no reply", attempt);
        }
        if (pingReply) xpc_release(pingReply);
        xpc_release(ping);
    }
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(message, ".Operation", 0x46434253);
    if (g_token != 0) xpc_dictionary_set_int64(message, ".Token", g_token);
    xpc_dictionary_set_value(message, "ByteStreamDetails", g_details);
    slog("send: FCBS with generated details");
    xpc_object_t reply = b27_send_sync(g_service, message, 10.0);
    if (reply) {
        if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
            int64_t error = xpc_dictionary_get_int64(reply, ".ErrorReturn");
            uint64_t objectId = xpc_dictionary_get_uint64(reply, ".ObjectID");
            slog("send: reply error=%lld objectID=%llu", (long long)error, (unsigned long long)objectId);
        } else {
            slog("send: reply error type");
        }
        xpc_release(reply);
    } else {
        slog("send: no reply");
    }
    xpc_release(message);
    return 0;
}

static xpc_object_t b27_send_sync(xpc_connection_t connection, xpc_object_t message, double timeout) {
    __block xpc_object_t result = NULL;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    xpc_connection_send_message_with_reply(connection, message, g_queue, ^(xpc_object_t reply) {
        if (reply) {
            xpc_retain(reply);
            result = reply;
        }
        dispatch_semaphore_signal(done);
    });
    dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeout * NSEC_PER_SEC)));
    return result;
}

static void b27_handle_peer_message(xpc_object_t message) {
    uint64_t op = 0;
    if (xpc_get_type(message) == XPC_TYPE_DICTIONARY) {
        op = xpc_dictionary_get_uint64(message, ".Operation");
    } else {
        slog("peer: non-dictionary message");
        return;
    }
    char text[8];
    slog("peer: op=%s (0x%llx)", op_text(op, text), (unsigned long long)op);

    xpc_object_t reply = xpc_dictionary_create_reply(message);
    switch (op) {
        case 0x2e706e67: {  // ping
            if (reply) {
                xpc_dictionary_set_uint64(reply, ".Operation", 0x2e706e67);
                xpc_dictionary_set_uint64(reply, ".ErrorReturn", 0);
                xpc_dictionary_set_uint64(reply, ".ServerCapabilities", 1);
                xpc_dictionary_set_int64(reply, ".Token", 1);
                xpc_connection_t peer = xpc_dictionary_get_remote_connection(message);
                if (peer) xpc_connection_send_message(peer, reply);
                slog("peer: pong");
            }
            break;
        }
        case 0x2e727031: {  // .rp1
            if (reply) {
                void *handle = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_NOW);
                typedef int32_t (*FillFn)(xpc_object_t);
                FillFn fill = handle ? (FillFn)dlsym(handle, "FigMemoryOriginBeginEstablishingMemoryRecipientByFillingInXPCMessage1") : NULL;
                if (fill) {
                    int32_t rc = fill(reply);
                    slog("peer: memory origin fill rc=%d", rc);
                } else {
                    slog("peer: fill symbol absent");
                }
                xpc_dictionary_set_uint64(reply, ".ErrorReturn", 0);
                xpc_connection_t peer = xpc_dictionary_get_remote_connection(message);
                if (peer) xpc_connection_send_message(peer, reply);
            }
            break;
        }
        case 0x2e727032: {  // .rp2
            void *handle = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_NOW);
            typedef int32_t (*CompleteFn)(xpc_object_t, void **);
            CompleteFn complete = handle ? (CompleteFn)dlsym(handle, "FigMemoryOriginCompleteEstablishingMemoryRecipientUsingXPCMessage2") : NULL;
            int32_t rc = -1;
            void *object = NULL;
            if (complete) {
                rc = complete(message, &object);
            }
            slog("peer: memory origin complete rc=%d object=%d", rc, object != NULL);
            if (rc == 0 && object) {
                typedef void *(*RetainFn)(void *);
                RetainFn retain = (RetainFn)dlsym(RTLD_DEFAULT, "CFRetain");
                g_memory_origin = retain ? retain(object) : object;
                slog("peer: memory origin retained %p", g_memory_origin);
            }
            if (reply) {
                xpc_dictionary_set_int64(reply, ".ErrorReturn", rc);
                xpc_connection_t peer = xpc_dictionary_get_remote_connection(message);
                if (peer) xpc_connection_send_message(peer, reply);
            }
            break;
        }
        case 0x646f6f6d: {  // doom
            if (reply) {
                xpc_dictionary_set_uint64(reply, ".Operation", 0x646f6f6d);
                xpc_dictionary_set_uint64(reply, ".ErrorReturn", 0);
                xpc_connection_t peer = xpc_dictionary_get_remote_connection(message);
                if (peer) xpc_connection_send_message(peer, reply);
                slog("peer: doom acked");
            }
            break;
        }
        default: {
            if (reply) {
                xpc_dictionary_set_uint64(reply, ".Operation", op);
                xpc_dictionary_set_uint64(reply, ".ErrorReturn", 0);
                xpc_connection_t peer = xpc_dictionary_get_remote_connection(message);
                if (peer) xpc_connection_send_message(peer, reply);
                slog("peer: acked unknown op");
            }
            break;
        }
    }
    if (reply) xpc_release(reply);
}

static void b27_listener_event(xpc_object_t event) {
    if (xpc_get_type(event) == XPC_TYPE_CONNECTION) {
        typedef pid_t (*GetPidFn)(xpc_connection_t);
        GetPidFn getPid = (GetPidFn)dlsym(RTLD_DEFAULT, "xpc_connection_get_pid");
        g_daemon_pid = getPid ? getPid(event) : 0;
        slog("listener: peer connected pid=%d", (int)g_daemon_pid);
        xpc_connection_set_event_handler(event, ^(xpc_object_t message) {
            b27_handle_peer_message(message);
        });
        xpc_connection_resume(event);
    } else if (xpc_get_type(event) == XPC_TYPE_ERROR) {
        slog("listener: error %s", xpc_dictionary_get_string(event, XPC_ERROR_KEY_DESCRIPTION));
    } else {
        slog("listener: other event");
    }
}

static void b27_service_event(xpc_object_t event) {
    if (xpc_get_type(event) == XPC_TYPE_ERROR) {
        slog("service: error %s", xpc_dictionary_get_string(event, XPC_ERROR_KEY_DESCRIPTION));
    }
}

static void b27_stream_worker(void *context) {
    (void)context;
    const char *service = g_service_name;
    if (g_queue == NULL) g_queue = dispatch_queue_create("b27.stream", NULL);

    g_listener = xpc_connection_create(NULL, g_queue);
    if (!g_listener) { slog("listener: create failed"); return; }
    xpc_connection_set_event_handler(g_listener, ^(xpc_object_t event) {
        b27_listener_event(event);
    });
    xpc_connection_resume(g_listener);
    xpc_endpoint_t endpoint = xpc_endpoint_create(g_listener);
    slog("listener: ready");

    typedef xpc_connection_t (*CreateMachService)(const char *name, dispatch_queue_t queue, uint64_t flags);
    CreateMachService create = (CreateMachService)dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service");
    g_service = create ? create(service, g_queue, 0) : NULL;
    if (!g_service) { slog("service: connect failed"); return; }
    xpc_connection_set_event_handler(g_service, ^(xpc_object_t event) {
        b27_service_event(event);
    });
    xpc_connection_resume(g_service);

    for (int attempt = 0; attempt < 3 && g_token == 0; attempt++) {
        xpc_object_t ping = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_uint64(ping, ".Operation", 0x2e706e67);
        xpc_dictionary_set_string(ping, ".ProcessName", "jsbench");
        xpc_dictionary_set_uint64(ping, ".IsDaemon", 0);
        xpc_object_t pingReply = b27_send_sync(g_service, ping, 6.0);
        if (pingReply) {
            if (xpc_get_type(pingReply) == XPC_TYPE_DICTIONARY) {
                g_token = xpc_dictionary_get_int64(pingReply, ".Token");
                slog("service: ping attempt %d token=%lld", attempt, (long long)g_token);
            } else {
                slog("service: ping attempt %d error", attempt);
            }
            xpc_release(pingReply);
        } else {
            slog("service: ping attempt %d no reply", attempt);
        }
        xpc_release(ping);
    }

    xpc_object_t details = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_value(details, "ServerEndpoint", endpoint);
    xpc_dictionary_set_int64(details, "ServerPID", (int64_t)getpid());
    xpc_dictionary_set_int64(details, "ServerPIDVersion", 1);

    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(message, ".Operation", 0x46434253);
    if (g_token != 0) xpc_dictionary_set_int64(message, ".Token", g_token);
    xpc_dictionary_set_value(message, "ByteStreamDetails", details);
    slog("service: sending FCBS");
    xpc_object_t reply = b27_send_sync(g_service, message, 10.0);
    if (reply) {
        const char *kind = xpc_get_type(reply) == XPC_TYPE_DICTIONARY ? "dictionary" : "error";
        slog("service: FCBS reply=%s", kind);
        if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
            int64_t error = xpc_dictionary_get_int64(reply, ".ErrorReturn");
            slog("service: FCBS error=%lld", (long long)error);
        }
        xpc_release(reply);
    } else {
        slog("service: FCBS no reply");
    }
    xpc_release(message);
    xpc_release(details);

    /* the stream server stays up for the lifetime of the process */
}

void b27_stream_start(void) {
    g_stream_used = 0;
    g_stream_log[0] = 0;
    if (g_queue == NULL) g_queue = dispatch_queue_create("b27.stream", NULL);
    dispatch_async_f(g_queue, NULL, b27_stream_worker);
}

const char *b27_stream_log(void) {
    return g_stream_log;
}

char *b27_stream_dump(void) {
    if (!g_details) return strdup("no details");
    char *desc = xpc_copy_description(g_details);
    return desc ? desc : strdup("no description");
}

#include <CoreFoundation/CoreFoundation.h>

/* Attach a CreationURL to the generated details so the daemon knows which file type to try. */
int b27_stream_add_url(const char *path) {
    if (!g_details || !path) return -1;
    void *cf = b27_lib("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation");
    if (!cf) return -2;
    typedef CFURLRef (*CreateURLFn)(CFAllocatorRef, const UInt8 *, CFIndex, Boolean);
    typedef xpc_object_t (*CreateXPCFn)(CFTypeRef);
    CreateURLFn makeURL = (CreateURLFn)dlsym(cf, "CFURLCreateFromFileSystemRepresentation");
    CreateXPCFn makeXPC = (CreateXPCFn)dlsym(cf, "_CFXPCCreateXPCObjectFromCFObject");
    if (!makeURL || !makeXPC) return -3;
    CFURLRef url = makeURL(kCFAllocatorDefault, (const UInt8 *)path, (CFIndex)strlen(path), false);
    if (!url) return -4;
    xpc_object_t wire = makeXPC(url);
    CFRelease(url);
    if (!wire) return -5;
    xpc_dictionary_set_value(g_details, "CreationURL", wire);
    xpc_release(wire);
    slog("details: CreationURL attached for %s", path);
    return 0;
}

void b27_stream_set_path(const char *path) {
    g_file_path[0] = 0;
    if (path) {
        strncpy(g_file_path, path, sizeof g_file_path - 1);
    }
}

int b27_stream_run(void) {
    if (!g_file_path[0]) return -1;
    g_details_quiet = 1;
    g_details_step = 31;
    g_details_rc = -9999;
    g_details_text[0] = 0;
    int ran = b27_guard_run(b27_details_body, NULL);
    g_details_quiet = 0;
    if (ran != 0) { slog("run: guard fault"); return -2; }
    if (g_details_rc != 0 || !g_details) { slog("run: details rc=%d", g_details_rc); return -3; }
    if (!g_service) return -4;
    if (g_token == 0) {
        xpc_object_t ping = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_uint64(ping, ".Operation", 0x2e706e67);
        xpc_dictionary_set_string(ping, ".ProcessName", "jsbench");
        xpc_dictionary_set_uint64(ping, ".IsDaemon", 0);
        xpc_object_t pingReply = b27_send_sync(g_service, ping, 10.0);
        if (pingReply && xpc_get_type(pingReply) == XPC_TYPE_DICTIONARY) {
            g_token = xpc_dictionary_get_int64(pingReply, ".Token");
        }
        if (pingReply) xpc_release(pingReply);
        xpc_release(ping);
    }
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(message, ".Operation", 0x46434253);
    if (g_token != 0) xpc_dictionary_set_int64(message, ".Token", g_token);
    xpc_dictionary_set_value(message, "ByteStreamDetails", g_details);
    xpc_object_t reply = b27_send_sync(g_service, message, 10.0);
    int result = 0;
    if (reply) {
        if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
            int64_t error = xpc_dictionary_get_int64(reply, ".ErrorReturn");
            result = (int)error;
            g_last_object_id = xpc_dictionary_get_uint64(reply, ".objectID");
            snprintf(g_object_id_text, sizeof g_object_id_text, "%llu", (unsigned long long)g_last_object_id);
            char *description = xpc_copy_description(reply);
            if (description) {
                strncpy(g_reply_text, description, sizeof g_reply_text - 1);
                g_reply_text[sizeof g_reply_text - 1] = 0;
                free(description);
            }
        } else {
            result = -5;
        }
        xpc_release(reply);
    } else {
        result = -6;
    }
    xpc_release(message);
    return result;
}

const char *b27_stream_reply_text(void) {
    return g_reply_text;
}

const char *b27_stream_object_id(void) {
    return g_object_id_text;
}

int b27_stream_op(uint32_t operation) {
    if (!g_service) return -4;
    if (g_last_object_id == 0) return -7;
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(message, ".Operation", operation);
    xpc_dictionary_set_uint64(message, ".objectID", g_last_object_id);
    if (g_token != 0) xpc_dictionary_set_int64(message, ".Token", g_token);
    xpc_object_t reply = b27_send_sync(g_service, message, 5.0);
    int result = 0;
    g_reply_text[0] = 0;
    if (reply) {
        if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
            result = (int)xpc_dictionary_get_int64(reply, ".ErrorReturn");
        } else {
            result = -5;
        }
        char *description = xpc_copy_description(reply);
        if (description) {
            strncpy(g_reply_text, description, sizeof g_reply_text - 1);
            g_reply_text[sizeof g_reply_text - 1] = 0;
            free(description);
        }
        xpc_release(reply);
    } else {
        result = -6;
    }
    xpc_release(message);
    return result;
}

int b27_stream_call(uint32_t operation, const char *key, int64_t value, const char *text) {
    if (!g_service) return -4;
    if (g_last_object_id == 0) return -7;
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(message, ".Operation", operation);
    xpc_dictionary_set_uint64(message, ".objectID", g_last_object_id);
    if (g_token != 0) xpc_dictionary_set_int64(message, ".Token", g_token);
    if (key && key[0]) {
        if (text) {
            xpc_dictionary_set_string(message, key, text);
        } else {
            xpc_dictionary_set_int64(message, key, value);
        }
    }
    xpc_object_t reply = b27_send_sync(g_service, message, 5.0);
    int result = 0;
    g_reply_text[0] = 0;
    if (reply) {
        if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
            result = (int)xpc_dictionary_get_int64(reply, ".ErrorReturn");
            uint64_t nested = xpc_dictionary_get_uint64(reply, ".objectID");
            if (nested) {
                g_last_object_id = nested;
                snprintf(g_object_id_text, sizeof g_object_id_text, "%llu", (unsigned long long)nested);
            }
        } else {
            result = -5;
        }
        char *description = xpc_copy_description(reply);
        if (description) {
            strncpy(g_reply_text, description, sizeof g_reply_text - 1);
            g_reply_text[sizeof g_reply_text - 1] = 0;
            free(description);
        }
        xpc_release(reply);
    } else {
        result = -6;
    }
    xpc_release(message);
    return result;
}

static char g_cfstring_buffer[512];
static intptr_t g_mediatoolbox_slide = 0;
static int g_mediatoolbox_slide_ready = 0;

static intptr_t b27_mediatoolbox_slide(void) {
    if (!g_mediatoolbox_slide_ready) {
        void *handle = b27_lib("/System/Library/Frameworks/MediaToolbox.framework/MediaToolbox");
        void *anchor = handle ? dlsym(handle, "FigAudioSessionCreateWithCMSessionAndMXSession") : NULL;
        if (anchor) {
            g_mediatoolbox_slide = (intptr_t)anchor - (intptr_t)0x196ff6088ull;
            g_mediatoolbox_slide_ready = 1;
        }
    }
    return g_mediatoolbox_slide;
}

const char *b27_cfstring_at(uint64_t vaddr) {
    g_cfstring_buffer[0] = 0;
    intptr_t slide = b27_mediatoolbox_slide();
    if (!slide) { snprintf(g_cfstring_buffer, sizeof g_cfstring_buffer, "no-slide"); return g_cfstring_buffer; }
    uint64_t *slot = (uint64_t *)(uintptr_t)(vaddr + (uint64_t)slide);
    uint64_t ref = *slot;
    if (!ref) { snprintf(g_cfstring_buffer, sizeof g_cfstring_buffer, "null"); return g_cfstring_buffer; }
    void *cf = b27_lib("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation");
    typedef int (*GetCStringFn)(void *, char *, long, unsigned);
    GetCStringFn getCString = cf ? (GetCStringFn)dlsym(cf, "CFStringGetCString") : NULL;
    typedef char *(*GetCStrPtrFn)(void *);
    GetCStrPtrFn getCStrPtr = cf ? (GetCStrPtrFn)dlsym(cf, "CFStringGetCStringPtr") : NULL;
    if (getCString && getCString((void *)ref, g_cfstring_buffer, 511, 0x08000100)) {
        return g_cfstring_buffer;
    }
    if (getCStrPtr) {
        const char *text = getCStrPtr((void *)ref);
        if (text) { snprintf(g_cfstring_buffer, sizeof g_cfstring_buffer, "%s", text); return g_cfstring_buffer; }
    }
    snprintf(g_cfstring_buffer, sizeof g_cfstring_buffer, "ref=0x%llx", (unsigned long long)ref);
    return g_cfstring_buffer;
}

void b27_stream_set_cfstr_address(uint64_t address) { (void)address; }

const char *b27_cfstring_runtime(uint64_t address) {
    g_cfstring_buffer[0] = 0;
    if (!address) { snprintf(g_cfstring_buffer, sizeof g_cfstring_buffer, "zero"); return g_cfstring_buffer; }
    uint64_t ref = *(uint64_t *)(uintptr_t)address;
    if (!ref) { snprintf(g_cfstring_buffer, sizeof g_cfstring_buffer, "null"); return g_cfstring_buffer; }
    void *cf = b27_lib("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation");
    typedef int (*GetCStringFn)(void *, char *, long, unsigned);
    GetCStringFn getCString = cf ? (GetCStringFn)dlsym(cf, "CFStringGetCString") : NULL;
    if (getCString && getCString((void *)ref, g_cfstring_buffer, 511, 0x08000100)) {
        return g_cfstring_buffer;
    }
    snprintf(g_cfstring_buffer, sizeof g_cfstring_buffer, "ref=0x%llx", (unsigned long long)ref);
    return g_cfstring_buffer;
}

int b27_stream_call2(uint32_t operation, const char *key1, int64_t value1,
                     const char *key2, int64_t value2) {
    if (!g_service) return -4;
    if (g_last_object_id == 0) return -7;
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(message, ".Operation", operation);
    xpc_dictionary_set_uint64(message, ".objectID", g_last_object_id);
    if (g_token != 0) xpc_dictionary_set_int64(message, ".Token", g_token);
    if (key1 && key1[0]) xpc_dictionary_set_int64(message, key1, value1);
    if (key2 && key2[0]) xpc_dictionary_set_int64(message, key2, value2);
    xpc_object_t reply = b27_send_sync(g_service, message, 5.0);
    int result = 0;
    g_reply_text[0] = 0;
    if (reply) {
        if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
            result = (int)xpc_dictionary_get_int64(reply, ".ErrorReturn");
            uint64_t nested = xpc_dictionary_get_uint64(reply, ".objectID");
            if (nested) {
                g_last_object_id = nested;
                snprintf(g_object_id_text, sizeof g_object_id_text, "%llu", (unsigned long long)nested);
            }
        } else {
            result = -5;
        }
        char *description = xpc_copy_description(reply);
        if (description) {
            strncpy(g_reply_text, description, sizeof g_reply_text - 1);
            g_reply_text[sizeof g_reply_text - 1] = 0;
            free(description);
        }
        xpc_release(reply);
    } else {
        result = -6;
    }
    xpc_release(message);
    return result;
}

int b27_stream_call_bool2(uint32_t operation, const char *key1, int64_t value1,
                          const char *key2, int boolValue) {
    if (!g_service) return -4;
    if (g_last_object_id == 0) return -7;
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(message, ".Operation", operation);
    xpc_dictionary_set_uint64(message, ".objectID", g_last_object_id);
    if (g_token != 0) xpc_dictionary_set_int64(message, ".Token", g_token);
    if (key1 && key1[0]) xpc_dictionary_set_int64(message, key1, value1);
    if (key2 && key2[0]) xpc_dictionary_set_bool(message, key2, boolValue ? true : false);
    xpc_object_t reply = b27_send_sync(g_service, message, 5.0);
    int result = 0;
    g_reply_text[0] = 0;
    if (reply) {
        if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
            result = (int)xpc_dictionary_get_int64(reply, ".ErrorReturn");
            uint64_t nested = xpc_dictionary_get_uint64(reply, ".objectID");
            if (nested) {
                g_last_object_id = nested;
                snprintf(g_object_id_text, sizeof g_object_id_text, "%llu", (unsigned long long)nested);
            }
        } else {
            result = -5;
        }
        char *description = xpc_copy_description(reply);
        if (description) {
            strncpy(g_reply_text, description, sizeof g_reply_text - 1);
            g_reply_text[sizeof g_reply_text - 1] = 0;
            free(description);
        }
        xpc_release(reply);
    } else {
        result = -6;
    }
    xpc_release(message);
    return result;
}

int b27_stream_reconnect(void) {
    if (!g_queue) g_queue = dispatch_queue_create("b27.stream.reconnect", NULL);
    if (!g_listener) {
        g_listener = xpc_connection_create(NULL, g_queue);
        if (!g_listener) { slog("reconnect: listener failed"); return -1; }
        xpc_connection_set_event_handler(g_listener, ^(xpc_object_t event) {
            b27_listener_event(event);
        });
        xpc_connection_resume(g_listener);
        slog("reconnect: listener ready");
    }
    xpc_endpoint_t endpoint = xpc_endpoint_create(g_listener);
    if (!endpoint) { slog("reconnect: endpoint failed"); return -2; }

    for (int attempt = 0; attempt < 3; attempt++) {
        if (g_service) { xpc_connection_cancel(g_service); xpc_release(g_service); g_service = NULL; }
        typedef xpc_connection_t (*CreateMachService)(const char *name, dispatch_queue_t queue, uint64_t flags);
        CreateMachService create = (CreateMachService)dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service");
        g_service = create ? create(g_service_name, g_queue, 0) : NULL;
        if (!g_service) { slog("reconnect: service failed"); continue; }
        xpc_connection_set_event_handler(g_service, ^(xpc_object_t event) {
            b27_service_event(event);
        });
        xpc_connection_resume(g_service);

        xpc_object_t ping = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_uint64(ping, ".Operation", 0x2e706e67);
        xpc_dictionary_set_string(ping, ".ProcessName", "jsbench");
        xpc_dictionary_set_uint64(ping, ".IsDaemon", 0);
        xpc_object_t pingReply = b27_send_sync(g_service, ping, 8.0);
        if (pingReply && xpc_get_type(pingReply) == XPC_TYPE_DICTIONARY) {
            g_token = xpc_dictionary_get_int64(pingReply, ".Token");
        }
        if (pingReply) xpc_release(pingReply);
        xpc_release(ping);
        if (g_token == 0) { slog("reconnect: attempt %d no token", attempt); continue; }

        xpc_object_t details = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_value(details, "ServerEndpoint", endpoint);
        xpc_dictionary_set_int64(details, "ServerPID", (int64_t)getpid());
        xpc_dictionary_set_int64(details, "ServerPIDVersion", 1);
        xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_uint64(message, ".Operation", 0x46434253);
        if (g_token != 0) xpc_dictionary_set_int64(message, ".Token", g_token);
        xpc_dictionary_set_value(message, "ByteStreamDetails", details);
        slog("reconnect: attempt %d sending FCBS", attempt);
        xpc_object_t reply = b27_send_sync(g_service, message, 12.0);
        int ok = 0;
        if (reply) {
            if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
                ok = (int)xpc_dictionary_get_int64(reply, ".ErrorReturn");
                slog("reconnect: attempt %d reply error=%d", attempt, ok);
            } else {
                slog("reconnect: attempt %d error reply", attempt);
            }
            xpc_release(reply);
        } else {
            slog("reconnect: attempt %d no reply", attempt);
        }
        xpc_release(message);
        xpc_release(details);
        if (ok == 0) { return 0; }
    }
    return -3;
}

static uint32_t fuzz_next(uint32_t *state) {
    *state = (*state * 1664525u) + 1013904223u;
    return *state;
}

int b27_fuzz_mutate(uint32_t seed) {
    if (!g_file_path[0]) return -1;
    int fd = open(g_file_path, O_RDONLY);
    if (fd < 0) return -2;
    uint8_t buffer[65536];
    ssize_t length = read(fd, buffer, sizeof buffer);
    close(fd);
    if (length <= 0) return -3;
    uint32_t state = seed * 2654435761u + 12345u;
    int mutations = 3 + (int)(fuzz_next(&state) % 6);
    for (int index = 0; index < mutations; index++) {
        uint32_t roll = fuzz_next(&state);
        ssize_t position = (ssize_t)(fuzz_next(&state) % (uint32_t)length);
        switch (roll % 4) {
            case 0:
                buffer[position] ^= (uint8_t)(1u << (fuzz_next(&state) % 8));
                break;
            case 1:
                buffer[position] = (uint8_t)fuzz_next(&state);
                break;
            case 2:
                if (position + 4 <= length) {
                    uint32_t value = fuzz_next(&state);
                    buffer[position] = (uint8_t)(value >> 24);
                    buffer[position + 1] = (uint8_t)(value >> 16);
                    buffer[position + 2] = (uint8_t)(value >> 8);
                    buffer[position + 3] = (uint8_t)value;
                }
                break;
            default: {
                static const uint8_t interesting[] = {0x00, 0x7F, 0x80, 0xFF, 0x01, 0x02, 0x10, 0x40};
                buffer[position] = interesting[fuzz_next(&state) % sizeof interesting];
                break;
            }
        }
    }
    fd = open(g_file_path, O_WRONLY | O_TRUNC);
    if (fd < 0) return -4;
    ssize_t written = write(fd, buffer, (size_t)length);
    close(fd);
    if (written != length) return -5;
    return mutations;
}

void b27_stream_set_service(const char *name) {
    if (!name) return;
    strncpy(g_service_name, name, sizeof g_service_name - 1);
    g_service_name[sizeof g_service_name - 1] = 0;
    g_token = 0;
    if (g_service) {
        xpc_connection_cancel(g_service);
        xpc_release(g_service);
        g_service = NULL;
    }
    slog("service name set to %s", g_service_name);
}

void *b27_videotoolbox_symbol(uint64_t vaddr) {
    void *handle = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox", RTLD_NOW);
    if (!handle) return NULL;
    void *anchor = dlsym(handle, "VTSessionSetProperty");
    if (!anchor) return NULL;
    intptr_t slide = (intptr_t)anchor - (intptr_t)0x18e8bff74ull;
    return (void *)((intptr_t)vaddr + slide);
}

uint64_t b27_stream_set_target_text(const char *text) {
    if (text == NULL) return g_last_object_id;
    unsigned long long value = strtoull(text, NULL, 10);
    g_last_object_id = (uint64_t)value;
    snprintf(g_object_id_text, sizeof g_object_id_text, "%llu", value);
    return g_last_object_id;
}

const char *b27_stream_target_text(void) {
    return g_object_id_text;
}

int b27_stream_call_big(uint32_t operation, const char *key, const char *value_text) {
    if (!g_service) return -4;
    if (g_last_object_id == 0) return -7;
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(message, ".Operation", operation);
    xpc_dictionary_set_uint64(message, ".objectID", g_last_object_id);
    if (g_token != 0) xpc_dictionary_set_int64(message, ".Token", g_token);
    if (key && key[0] && value_text) {
        xpc_dictionary_set_uint64(message, key, strtoull(value_text, NULL, 10));
    }
    xpc_object_t reply = b27_send_sync(g_service, message, 5.0);
    int result = 0;
    g_reply_text[0] = 0;
    if (reply) {
        if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
            result = (int)xpc_dictionary_get_int64(reply, ".ErrorReturn");
            uint64_t nested = xpc_dictionary_get_uint64(reply, ".objectID");
            if (nested) {
                g_last_object_id = nested;
                snprintf(g_object_id_text, sizeof g_object_id_text, "%llu", (unsigned long long)nested);
            }
        } else {
            result = -5;
        }
        char *description = xpc_copy_description(reply);
        if (description) {
            strncpy(g_reply_text, description, sizeof g_reply_text - 1);
            g_reply_text[sizeof g_reply_text - 1] = 0;
            free(description);
        }
        xpc_release(reply);
    } else {
        result = -6;
    }
    xpc_release(message);
    return result;
}
