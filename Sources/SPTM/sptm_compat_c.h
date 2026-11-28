#ifndef SPTM_COMPAT_C_H
#define SPTM_COMPAT_C_H

#include <stdio.h>

#define SPTM_LOG(fmt, ...) do { printf("[SPTM] " fmt "\n", ##__VA_ARGS__); fflush(stdout); } while (0)

#endif
