#ifndef JSBENCH_BRIDGING_HEADER_H
#define JSBENCH_BRIDGING_HEADER_H

#include <stdint.h>
#include <stddef.h>

int b27_guard_install(const char *path);
int b27_guard_run(void (*body)(void *), void *context);
long b27_guard_hits(void);
void b27_guard_redirect(uint64_t target);
void b27_guard_redirect_site(uint64_t target);
int b27_guard_was_redirected(void);
int b27_font_bitmap_only(void *font);
void b27_guard_note(const char *text);
const char *b27_guard_last(void);
void b27_guard_log_clear(void);
void b27_guard_set_phase(int value);
int b27_guard_get_phase(void);

uint64_t b27_malloc_size(uint64_t address);
int b27_vm_region(uint64_t address, uint64_t *start, uint64_t *size, int *protection);
uint64_t b27_io_open(const char *name);
int b27_io_close(uint64_t connection);
int b27_io_call(uint64_t connection, uint32_t selector,
                const void *input, size_t inputSize,
                void *output, size_t *outputSize);
int b27_io_call_scalar(uint64_t connection, uint32_t selector,
                       const uint64_t *input, uint32_t inputCount,
                       uint64_t *output, uint32_t *outputCount);

#endif

void b27_cf_release(const void *ref);

int b27_cf_release_selftest(void);

uint64_t b27_uaf_create(int length);
uint64_t b27_uaf_address(void);
int b27_uaf_release(void);
int b27_uaf_probe(uint64_t address, int* out_length, uint64_t* out_base, uint64_t* out_isa);
uint64_t b27_uaf_reclaim(int total, const uint8_t* bytes, int count);

uint64_t b27_uaf_cycle(const uint8_t* bytes, int count, int total, uint64_t* out_freed);

uint64_t b27_uaf_cycle_spray(const uint8_t* bytes, int count, int total, int attempts, uint64_t* out_freed, int* out_index);

int b27_uaf_create_many(int count, int length, uint64_t* out, int max);
void b27_uaf_free_many(void);
int b27_uaf_spray_list(int total, int attempts, uint64_t* out, int max);
void b27_uaf_spray_release(void);

int b27_uaf_spray_fill(int total, int attempts, const uint8_t* bytes, int count, uint64_t* out, int max);

int b27_uaf_free_and_fill(int total, int attempts, const uint8_t* bytes, int count, uint64_t* out, int max);

int b27_uaf_replace(uint64_t address, int offset, const uint8_t* payload, int count);
int b27_uaf_read(uint64_t address, int offset, uint8_t* out, int count);

int b27_cf_retain_count(uint64_t address);
int b27_cf_zero_field(uint64_t address, int offset, int size);

uint64_t b27_uaf_free_one(int index);
uint64_t b27_uaf_fill_after_one(int total, int attempts, const uint8_t* bytes, int count, uint64_t* out, int max);

int escape_group_available(const char *group);
int64_t escape_grant(const char *target, const char *group, uint64_t flags);
int escape_revoke(void);
int escape_find(const char *prefix, char *out, size_t out_size, uint64_t limit);
int escape_write_file(const char *path, const uint8_t *bytes, int count);
int escape_read_file(const char *path, uint8_t *out, int max);
int escape_stat_path(const char *path);

int escape_container_path(const char *identifier, uint64_t cls, char *out, size_t out_size);

int escape_unlink_path(const char *path);

int escape_list_dir(const char *path, char *out, size_t out_size);

char *b27_figxpc_fd_probe(const char *path);
int b27_figxpc_list(const char *path, char *out, size_t capacity);

char *b27_figxpc_fuzz(const char *path, uint64_t options, uint64_t hs1, uint64_t hs2, uint64_t hs3, const uint8_t *extra, int extraLen, int extraAsData);

char *b27_figxpc_campaign(int iterations, uint64_t seed);

char *b27_cfurl_wire(const char *path);
char *b27_figxpc_raw(const char *path, int mode);

char *b27_figxpc_url_custom(const char *templatePath, const char *string, int depth);

int b27_mach_lookup(const char *name, int *outPort);

int escape_find_from(const char *prefix, char *out, size_t out_size, uint64_t startId, uint64_t limit);

char *b27_sbs_call(const char *argument, const char *second, int variant);

char *b27_sandbox_probe(const uint8_t *data, int dataLen, const char *extensionPath, int mode);

void b27_stream_start(void);
const char *b27_stream_log(void);

void b27_stream_details(uint32_t pidversion, const uint8_t *payload, int len, int step);
const char *b27_stream_details_text(void);
int b27_stream_details_rc(void);
int b27_stream_send_details(void);

char *b27_stream_dump(void);

int b27_stream_add_url(const char *path);

void b27_stream_set_path(const char *path);

int b27_stream_run(void);

const char *b27_stream_reply_text(void);

int b27_stream_op(uint32_t operation);
const char *b27_stream_object_id(void);

int b27_stream_call(uint32_t operation, const char *key, int64_t value, const char *text);

const char *b27_cfstring_at(uint64_t vaddr);

void b27_stream_set_cfstr_address(uint64_t address);

const char *b27_cfstring_runtime(uint64_t address);

int b27_stream_call2(uint32_t operation, const char *key1, int64_t value1, const char *key2, int64_t value2);

int b27_stream_call_bool2(uint32_t operation, const char *key1, int64_t value1, const char *key2, int boolValue);

int b27_stream_reconnect(void);

int b27_fuzz_mutate(uint32_t seed);

void b27_stream_set_service(const char *name);

void *b27_videotoolbox_symbol(uint64_t vaddr);

int b27_h264_mmco(int lt_index);
const char *b27_h264_mmco_text(void);

uint64_t b27_kaslr_timing(void);
const char *b27_kaslr_timing_text(void);
const char *b27_kaslr_timing_log(void);

const char *b27_decmpfs_leak(void);
const char *b27_decmpfs_log(void);

const char *b27_kqueue_leak(void);
const char *b27_mach_exception_leak(void);
const char *b27_procinfo_leak(void);
const char *b27_iosurface_race(int mode);

const char *b27_iosurface_uaf(void);
const char *b27_iosurface_notify_uaf(void);
const char *b27_iosurface_uaf_log(void);
const char *b27_iosurface_notify_log(void);

const char *b27_handle_krw(void);
const char *b27_handle_krw_log(void);

const char *b27_isurf_registry(void);
const char *b27_isurf_registry_log(void);
const char *b27_isurf_field(int field, const char *value_hex, int size);
const char *b27_isurf_triple(void);
const char *b27_isurf_uaf_run(void);
const char *b27_isurf_uaf_log(void);
const char *b27_sraw_open(double type);
const char *b27_sraw_close(double type);
const char *b27_sraw_init(double type);
const char *b27_sraw_init_ex(double type, double flags, double scale_fp);
const char *b27_sraw_pixels(double type, double flags, double scale_fp);
const char *b27_sraw_run(double type, double flags, double scale_fp, double sel, double outsize);
const char *b27_sraw_post(double type, double flags, double scale_fp, double sel, double outsize);
const char *b27_sraw_info(double sel, double outsize);
const char *b27_sraw_lifetime(double type, double mode);
const char *b27_iossurf_keys(void);
const char *b27_isurf_addr(double mode);
const char *b27_isurf_scaler(double mode);
const char *b27_sraw_fw_probe(double mode);
const char *b27_sraw_call(double type, double sel, double insize, double flags);
const char *b27_sraw_last(void);
const char *b27_decmpfs_run(double mode);
const char *b27_decmpfs_lz(double loops);
const char *b27_decmpfs_lz_hex(double off, double len);
const char *b27_decmpfs_lz_scan(double iters);
const char *b27_decmpfs_dump(double iters);
const char *b27_decmpfs_dump_read(double iters);
const char *b27_decmpfs_hunt(double iters);
const char *b27_decmpfs_hunt_fresh(double iters);
const char *b27_decmpfs_last(void);
const char *b27_kaslr_sysctl(void);
const char *b27_h9_probe(double mode);
const char *b27_h9_probe2(double mode, double codec, double flag);
const char *b27_h9_session(double neg, double codec);
const char *b27_h9_layout(double neg, double entry);
const char *b27_h9_geom(double w, double h, double bgra);
const char *b27_h9_fps_ptr(double hi, double lo);
const char *b27_h9_selfptr(double off);
const char *b27_h9_selfcheck(void);
const char *b27_h9_fixedva(double hi, double lo, double w, double h, double mode);
const char *b27_h9_fixcheck(void);
const char *b27_h9_new_session_pat(double pat, double qhi, double qlo, double q2hi, double q2lo);
const char *b27_h9_new_session(void);
const char *b27_h9_attack(double pins, double target);
const char *b27_h9_attack2(double pins, double target, double fps0);
const char *b27_h9_attack3(double pins, double target, double fps0, double dump0);
const char *b27_h9_attack4(double pins, double target, double dump_hi, double dump_lo);
const char *b27_h9_setmark(double v, double first, double last);
const char *b27_h9_ntl_kext(double ntl, double off_hi, double off_lo, double qhi, double qlo);
const char *b27_h9_atk_close(void);
const char *b27_h9_atk_flush(void);
const char *b27_h9_ntl(double ntl);
const char *b27_h9_phase_c(double pins, double target);
const char *b27_h9_last(void);
const char *b27_cgtrigger_run(const char *path, double mode);
const char *b27_cgtrigger_last(void);
const char *b27_pgfree_run(double seconds);
void b27_pgfree_stop(void);
const char *b27_pgfree_log(void);
const char *b27_pgfree_state(void);
const char *b27_spgf_run(double ms, double free_surfaces);
void b27_spgf_stop(void);
const char *b27_spgf_log(void);
const char *b27_spgf_state(void);
void b27_spgf_fti(double on);

const char *b27_hid_info(void);
int b27_hid_set(const char *key, int mode, double number, const char *text);

const char *b27_hid_step(void);
int b27_hid_open(int type);
int b27_hid_apply(const char *key, int mode, double number, const char *text);
int b27_hid_apply_hex(const char *key, int index, const char *hex);
int b27_hid_apply_multi_hex(int index, const char *key, const char *hex);
const char *b27_hid_copy_hex(int index, const char *key);
const char *b27_hid_symbols(void);
const char *b27_hid_devices(void);
const char *b27_hid_device_setdesc(int index, const char *hex);
const char *b27_hid_device_report(int index, int reportID, int length);
const char *b27_hid_user_device(const char *hex);
const char *b27_hid_virtual_service(const char *hex);
const char *b27_hid_virtual_service_mode(int mode, const char *hex);
const char *b27_cmm_convert(void);
const char *b27_ipcuf_run(double mode);
const char *b27_ipcuf_result(void);
const char *b27_ipcuf_log(void);
const char *b27_ipcuf_probe(void);
int b27_ipcuf_rs_setup(void);
int b27_ipcuf_rs_step(double n);
void b27_ipcuf_rs_stop(void);
const char *b27_ipcuf_rs_state(void);
void b27_ipcuf_rs_spin(double v);
void b27_ipcuf_rs_window(double on, double win);
const char *b27_hid_system_set_hex(const char *key, const char *hex);

const char *b27_hdr_info(void);
int b27_hdr_parse(const uint8_t *bytes, int length, int use_vdr_dm);

uint64_t b27_stream_set_target_text(const char *text);
const char *b27_stream_target_text(void);

int b27_stream_call_big(uint32_t operation, const char *key, const char *value_text);

const char *b27_mem_scan(const uint8_t *marker, int marker_len, uint64_t start, uint64_t max_size);

uint64_t b27_dladdr_base(const char *symbol);

const char *b27_mem_find(const uint8_t *marker, int marker_len, uint64_t start, uint64_t max_size);

int b27_mtrace_start(void);
int b27_mtrace_stop(void);
const char *b27_mtrace_dump(uintptr_t minimum_size, uintptr_t maximum_size, int allocation_only);
int b27_mtrace_available(void);

int b27_ztrace_start(void);
int b27_ztrace_stop(void);
int b27_ztrace_installed(void);
extern volatile int b27_guard_phase;
int b27_dmstack_thread(const void *payload, size_t len, size_t window, const char *spec, const char *outPath);
