#ifndef PROC_INFO_COMPAT_H
#define PROC_INFO_COMPAT_H

/*
 * Minimal proc_info struct definitions for iOS (sys/proc_info.h unavailable in SDK).
 * Sourced from XNU open-source headers — layout stable since iOS 10.
 * Used only for byte-scanning leak probes (KASLR defeat).
 */

#include <stdint.h>
#include <sys/types.h>

#ifndef PROC_PIDTASKINFO
#define PROC_PIDTASKINFO        4
#endif
#ifndef PROC_PIDTASKALLINFO
#define PROC_PIDTASKALLINFO     2
#endif
#ifndef PROC_PIDTBSDINFO
#define PROC_PIDTBSDINFO        3
#endif
#ifndef PROC_PIDTHREADINFO
#define PROC_PIDTHREADINFO      5
#endif
#ifndef PROC_PIDLISTTHREADS
#define PROC_PIDLISTTHREADS     6
#endif
#ifndef PROC_PIDLISTFDS
#define PROC_PIDLISTFDS         1
#endif
#ifndef PROC_PIDREGIONPATHINFO
#define PROC_PIDREGIONPATHINFO  8
#endif

#ifndef PROX_FDTYPE_VNODE
#define PROX_FDTYPE_VNODE       1
#endif

#pragma pack(push, 4)

struct proc_bsdinfo {
    uint32_t    pbi_flags;
    uint32_t    pbi_status;
    uint32_t    pbi_xstatus;
    uint32_t    pbi_pid;
    uint32_t    pbi_ppid;
    uid_t       pbi_uid;
    gid_t       pbi_gid;
    uid_t       pbi_ruid;
    gid_t       pbi_rgid;
    uid_t       pbi_svuid;
    gid_t       pbi_svgid;
    uint32_t    rfu_1;
    char        pbi_comm[16];
    char        pbi_name[32];
    uint32_t    pbi_nfiles;
    uint32_t    pbi_pgid;
    uint32_t    pbi_pjobc;
    uint32_t    e_tdev;
    uint32_t    e_tpgid;
    int32_t     pbi_nice;
    uint64_t    pbi_start_tvsec;
    uint64_t    pbi_start_tvusec;
};

struct proc_taskinfo {
    uint64_t    pti_virtual_size;
    uint64_t    pti_resident_size;
    uint64_t    pti_total_user;
    uint64_t    pti_total_system;
    uint64_t    pti_threads_user;
    uint64_t    pti_threads_system;
    int32_t     pti_policy;
    int32_t     pti_faults;
    int32_t     pti_pageins;
    int32_t     pti_cow_faults;
    int32_t     pti_messages_sent;
    int32_t     pti_messages_received;
    int32_t     pti_syscalls_mach;
    int32_t     pti_syscalls_unix;
    int32_t     pti_csw;
    int32_t     pti_threadnum;
    int32_t     pti_numrunning;
    int32_t     pti_priority;
};

struct proc_threadinfo {
    uint64_t    pth_user_time;
    uint64_t    pth_system_time;
    int32_t     pth_cpu_usage;
    int32_t     pth_policy;
    int32_t     pth_run_state;
    int32_t     pth_flags;
    int32_t     pth_sleep_time;
    int32_t     pth_curpri;
    int32_t     pth_priority;
    int32_t     pth_maxpriority;
    char        pth_name[64];
};

struct proc_taskallinfo {
    struct proc_bsdinfo pbsd;
    struct proc_taskinfo ptinfo;
};

struct proc_fdinfo {
    int32_t     proc_fd;
    uint32_t    proc_fdtype;
};

struct vinfo_stat {
    uint32_t    vst_dev;
    uint16_t    vst_mode;
    uint16_t    vst_nlink;
    uint64_t    vst_ino;
    uid_t       vst_uid;
    gid_t       vst_gid;
    int64_t     vst_atime;
    int64_t     vst_atimensec;
    int64_t     vst_mtime;
    int64_t     vst_mtimensec;
    int64_t     vst_ctime;
    int64_t     vst_ctimensec;
    int64_t     vst_birthtime;
    int64_t     vst_birthtimensec;
    off_t       vst_size;
    int64_t     vst_blocks;
    int32_t     vst_blksize;
    uint32_t    vst_flags;
    uint32_t    vst_gen;
    uint32_t    vst_rdev;
    int64_t     vst_qspare[2];
};

struct vnode_info {
    struct vinfo_stat   vi_stat;
    int                 vi_type;
    int                 vi_pad;
    fsid_t              vi_fsid;
};

struct vnode_info_path {
    struct vnode_info    vip_vi;
    char                 vip_path[1024];
};

struct proc_regioninfo {
    uint32_t    pri_protection;
    uint32_t    pri_max_protection;
    uint32_t    pri_inheritance;
    uint32_t    pri_flags;
    uint64_t    pri_offset;
    uint32_t    pri_behavior;
    uint32_t    pri_user_wiredcount;
    uint32_t    pri_user_tag;
    uint32_t    pri_pages_resident;
    uint32_t    pri_pages_shared_now_private;
    uint32_t    pri_pages_swapped_out;
    uint32_t    pri_pages_dirtied;
    uint32_t    pri_ref_count;
    uint32_t    pri_shadow_depth;
    uint32_t    pri_share_mode;
    uint32_t    pri_private_pages_resident;
    uint32_t    pri_shared_pages_resident;
    uint32_t    pri_obj_id;
    uint32_t    pri_depth;
    uint64_t    pri_address;
    uint64_t    pri_size;
};

struct proc_regionwithpathinfo {
    struct proc_regioninfo  prp_prinfo;
    struct vnode_info_path  prp_vip;
};

#pragma pack(pop)

// proc_pidinfo — not in iOS SDK, but available at runtime via libproc
extern int proc_pidinfo(int pid, int flavor, uint64_t arg,
                         void *buffer, int buffersize);

#endif /* PROC_INFO_COMPAT_H */
