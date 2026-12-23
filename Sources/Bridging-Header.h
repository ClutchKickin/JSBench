#ifndef JSBENCH_BRIDGING_HEADER_H
#define JSBENCH_BRIDGING_HEADER_H

#include <stdint.h>
#include <stddef.h>
#include <JavaScriptCore/JavaScriptCore.h>

// ── Harness init ──
void harness_init(JSContextRef ctx);

// ── Guard ──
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

// ── Memory / IO ──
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

// ── CF release ──
void b27_cf_release(const void *ref);
int b27_cf_release_selftest(void);

// ── UAF primitives ──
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

// ── Escape ──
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

// ── FigXPC ──
char *b27_figxpc_fd_probe(const char *path);

// ── Stream / Fuzz ──
void b27_stream_set_service(const char *service);
int b27_stream_call(uint32_t op, const char *key, int64_t value, const char *key2, int64_t flag2);
int b27_stream_call2(uint32_t op, const char *key1, int64_t value, const char *key2, int64_t flag2);
int b27_stream_call_bool2(uint32_t op, const char *key1, int64_t value, const char *key2, int flag2);
const char *b27_stream_reply_text(void);
int b27_stream_reconnect(void);
uint32_t b27_fuzz_mutate(uint32_t seed);
const char *b27_stream_object_id(void);
void b27_stream_set_cfstr_address(uint64_t address);
const char *b27_cfstring_at(uint64_t address);
const char *b27_cfstring_runtime(uint64_t address);

// ── H264 MMCO ──
int b27_h264_mmco(int32_t index);
const char *b27_h264_mmco_text(void);

// ── M2Scaler exploit primitives ──
int m2scaler_probe(int width, int height, char *out);
int kernel_set_task_port(int port);
int kernel_read(uint64_t addr, uint8_t *out, int size);
int kernel_write(uint64_t addr, const uint8_t *bytes, int size);
uint64_t mem_alloc(int size);
void mem_free(uint64_t ptr);
int mem_read4(uint64_t addr, uint64_t *out);
int mem_write4(uint64_t addr, uint64_t val);
int mem_read32(uint64_t addr, uint32_t *out);
int mem_write32(uint64_t addr, uint32_t val);
int spray_alloc(int index, int size, uint8_t *out);
int spray_get(int index, uint8_t *out);
void spray_free(void);
int mach_read(uint64_t port, uint64_t addr, uint8_t *out);
int mach_write(uint64_t port, uint64_t addr, const uint8_t *bytes, int size);
const char *harness_version(void);

#endif
