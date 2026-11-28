#ifndef SPTM_COMPAT_H
#define SPTM_COMPAT_H

#import <Foundation/Foundation.h>
#include <stdio.h>

#define SPTM_LOG(fmt, ...) NSLog(@"[SPTM] " fmt, ##__VA_ARGS__)

#endif
