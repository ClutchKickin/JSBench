#ifndef KASLR_TIMING_ORACLE_H
#define KASLR_TIMING_ORACLE_H

#include <stdint.h>
#include <stdbool.h>

#define TIMING_LOG_SIZE     16384
#define TIMING_MAX_CANDIDATES 64

typedef struct {
    uint64_t slide;
    uint64_t addr;
    double   avg_ns;
    double   median_ns;
    double   stddev_ns;
    int      samples;
    double   z_score;
} timing_candidate_t;

typedef struct {
    bool     kaslr_defeated;
    uint64_t kernel_slide;
    uint64_t kernel_base;
    char     method[64];

    int      candidates_tested;
    int      outliers_found;
    timing_candidate_t best;

    int      logbuf_len;
    char     logbuf[TIMING_LOG_SIZE];
} timing_oracle_result_t;

uint64_t kaslr_probe_timing_oracle(timing_oracle_result_t *result);

#endif
