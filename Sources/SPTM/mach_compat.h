#ifndef MACH_COMPAT_H
#define MACH_COMPAT_H

#include <stdint.h>
#include <mach/mach_types.h>
#include <mach/kern_return.h>
#include <mach/message.h>
#include <mach/mach_init.h>
#include <mach/port.h>

/* vm functions - available but mach_vm.h is blocked on iOS */
extern kern_return_t vm_allocate(vm_map_t, vm_address_t *, vm_size_t, int);
extern kern_return_t vm_deallocate(vm_map_t, vm_address_t, vm_size_t);
#ifndef VM_FLAGS_ANYWHERE
#define VM_FLAGS_ANYWHERE 1
#endif

#endif
