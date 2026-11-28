#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

typedef void *(*SetRBSPFn)(void *, unsigned char *, unsigned long);
typedef void *(*ParseRPUDataFn)(void *, void *, void *);
typedef void *(*VdrDmPayloadFn)(void *);

static void *g_hdr = NULL;
static SetRBSPFn g_set_rbsp = NULL;
static ParseRPUDataFn g_parse_rpu = NULL;
static VdrDmPayloadFn g_vdr_dm = NULL;
typedef void (*CtorFn)(void *);
static CtorFn g_ctor = NULL;
static char g_info[512] = "init";

static int hdr_load(void) {
    if (g_hdr != NULL) {
        return 1;
    }
    g_hdr = dlopen("/System/Library/PrivateFrameworks/HDRProcessing.framework/HDRProcessing", RTLD_NOW);
    if (g_hdr == NULL) {
        snprintf(g_info, sizeof g_info, "dlopen failed: %s", dlerror());
        return 0;
    }
    g_set_rbsp = (SetRBSPFn)dlsym(g_hdr, "_ZN16EDRMetaData_RBSP7setRBSPEPhm");
    g_parse_rpu = (ParseRPUDataFn)dlsym(g_hdr, "_ZN16EDRMetaData_RBSP14parse_rpu_dataEP12RPU_MetaDataP11DM_MetaData");
    g_vdr_dm = (VdrDmPayloadFn)dlsym(g_hdr, "_ZN16EDRMetaData_RBSP20vdr_dm_data_payloadEv");
    if (g_parse_rpu != NULL) {
        uintptr_t raw = ((uintptr_t)g_parse_rpu) & 0x0000FFFFFFFFFFFFULL;
        g_ctor = (CtorFn)(raw - 0x3688);
    }
    snprintf(g_info, sizeof g_info, "loaded=%d setRBSP=%d parse=%d vdrDm=%d ctor=%d",
             g_hdr != NULL, g_set_rbsp != NULL, g_parse_rpu != NULL, g_vdr_dm != NULL, g_ctor != NULL);
    return g_set_rbsp != NULL && g_parse_rpu != NULL;
}

const char *b27_hdr_info(void) {
    hdr_load();
    return g_info;
}

int b27_hdr_parse(const uint8_t *bytes, int length, int use_vdr_dm) {
    if (!hdr_load()) {
        return -1;
    }
    size_t object_size = 0x4000;
    size_t rpu_size = 0x40000;
    size_t dm_size = 0x40000;
    unsigned char *object = (unsigned char *)calloc(1, object_size);
    unsigned char *rpu = (unsigned char *)calloc(1, rpu_size);
    unsigned char *dm = (unsigned char *)calloc(1, dm_size);
    if (object == NULL || rpu == NULL || dm == NULL) {
        free(object); free(rpu); free(dm);
        return -2;
    }
    if (g_ctor != NULL) {
        g_ctor(object);
    }
    g_set_rbsp(object, (unsigned char *)bytes, (unsigned long)length);
    if (use_vdr_dm) {
        g_vdr_dm(object);
    } else {
        g_parse_rpu(object, rpu, dm);
    }
    free(object); free(rpu); free(dm);
    return 0;
}
