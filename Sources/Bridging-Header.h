#ifndef JSBENCH_BRIDGING_HEADER_H
#define JSBENCH_BRIDGING_HEADER_H

#include <stdint.h>
#include <stddef.h>
#include <JavaScriptCore/JavaScriptCore.h>

// ── Harness init ──
void harness_init(JSContextRef ctx);

// ── Guard phase (needed by MediaProbe.swift) ──
void b27_guard_set_phase(int value);
int b27_guard_get_phase(void);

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
