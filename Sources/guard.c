// Fault guard.
//
// Installs handlers for the fatal signals, writes a record of the fault with write(2) from a preallocated
// buffer, and jumps back to the point where the guarded run started. Everything here is async-signal-safe:
// no allocation, no locks, no stdio.

#include <signal.h>
#include <setjmp.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/ucontext.h>
#include <mach/mach.h>
#include <CoreGraphics/CoreGraphics.h>
#include <stdbool.h>

extern bool CGFontIsBitmapOnly(CGFontRef font);

#define GUARD_DEPTH 8
static sigjmp_buf guard_jump[GUARD_DEPTH];
static _Thread_local volatile sig_atomic_t guard_armed[GUARD_DEPTH];
static _Thread_local int guard_depth = 0;
static volatile sig_atomic_t guard_hits = 0;
static int guard_fd = -1;
static char guard_buffer[2048];
static char guard_last[2048];

static void put_text(char **cursor, const char *text) {
    while (*text && *cursor < guard_buffer + sizeof guard_buffer - 1) *(*cursor)++ = *text++;
}

static void put_hex(char **cursor, uint64_t value) {
    static const char digits[] = "0123456789abcdef";
    char local[18];
    int index = 16;
    local[17] = 0;
    for (int i = 0; i < 16; i++) {
        local[index--] = digits[value & 0xF];
        value >>= 4;
    }
    put_text(cursor, "0x");
    put_text(cursor, local + 1);
}

static void put_int(char **cursor, long value) {
    char local[24];
    int index = 23;
    int negative = value < 0;
    if (negative) value = -value;
    local[index] = 0;
    do {
        local[--index] = (char)('0' + value % 10);
        value /= 10;
    } while (value > 0 && index > 0);
    if (negative) local[--index] = '-';
    put_text(cursor, local + index);
}

volatile int b27_guard_phase = 0;

static void write_record(int signal_number, siginfo_t *info, void *context) {
    char *cursor = guard_buffer;
    uint64_t pc = 0, lr = 0, sp = 0, far = 0, esr = 0, x0 = 0;
    uint64_t x8 = 0, x9 = 0, x19 = 0, x20 = 0;
    uint64_t x2 = 0, x10 = 0, x21 = 0, x22 = 0, x23 = 0, x26 = 0, x28 = 0;
    uint64_t x11 = 0, x12 = 0, x13 = 0, x24 = 0, x25 = 0, x27 = 0;

    if (context) {
        ucontext_t *uc = (ucontext_t *)context;
        pc = uc->uc_mcontext->__ss.__pc;
        lr = uc->uc_mcontext->__ss.__lr;
        sp = uc->uc_mcontext->__ss.__sp;
        x0 = uc->uc_mcontext->__ss.__x[0];
        x8 = uc->uc_mcontext->__ss.__x[8];
        x9 = uc->uc_mcontext->__ss.__x[9];
        x19 = uc->uc_mcontext->__ss.__x[19];
        x20 = uc->uc_mcontext->__ss.__x[20];
        x2 = uc->uc_mcontext->__ss.__x[2];
        x10 = uc->uc_mcontext->__ss.__x[10];
        x21 = uc->uc_mcontext->__ss.__x[21];
        x22 = uc->uc_mcontext->__ss.__x[22];
        x23 = uc->uc_mcontext->__ss.__x[23];
        x26 = uc->uc_mcontext->__ss.__x[26];
        x11 = uc->uc_mcontext->__ss.__x[11];
        x12 = uc->uc_mcontext->__ss.__x[12];
        x13 = uc->uc_mcontext->__ss.__x[13];
        x24 = uc->uc_mcontext->__ss.__x[24];
        x25 = uc->uc_mcontext->__ss.__x[25];
        x27 = uc->uc_mcontext->__ss.__x[27];
        x28 = uc->uc_mcontext->__ss.__x[28];
        far = uc->uc_mcontext->__es.__far;
        esr = uc->uc_mcontext->__es.__esr;
    }

    put_text(&cursor, " phase=");
    put_int(&cursor, b27_guard_phase);
    put_text(&cursor, "fault sig=");
    put_int(&cursor, signal_number);
    put_text(&cursor, " addr=");
    put_hex(&cursor, info ? (uint64_t)(uintptr_t)info->si_addr : 0);
    put_text(&cursor, " pc=");
    put_hex(&cursor, pc);
    put_text(&cursor, " lr=");
    put_hex(&cursor, lr);
    put_text(&cursor, " sp=");
    put_hex(&cursor, sp);
    put_text(&cursor, " far=");
    put_hex(&cursor, far);
    put_text(&cursor, " esr=");
    put_hex(&cursor, esr);
    put_text(&cursor, " x0=");
    put_hex(&cursor, x0);
    put_text(&cursor, " x8=");
    put_hex(&cursor, x8);
    put_text(&cursor, " x9=");
    put_hex(&cursor, x9);
    put_text(&cursor, " x19=");
    put_hex(&cursor, x19);
    put_text(&cursor, " x20=");
    put_hex(&cursor, x20);
    put_text(&cursor, " x2=");
    put_hex(&cursor, x2);
    put_text(&cursor, " x10=");
    put_hex(&cursor, x10);
    put_text(&cursor, " x21=");
    put_hex(&cursor, x21);
    put_text(&cursor, " x22=");
    put_hex(&cursor, x22);
    put_text(&cursor, " x23=");
    put_hex(&cursor, x23);
    put_text(&cursor, " x26=");
    put_hex(&cursor, x26);
    put_text(&cursor, " x28=");
    put_hex(&cursor, x28);
    put_text(&cursor, " x11=");
    put_hex(&cursor, x11);
    put_text(&cursor, " x12=");
    put_hex(&cursor, x12);
    put_text(&cursor, " x13=");
    put_hex(&cursor, x13);
    put_text(&cursor, " x24=");
    put_hex(&cursor, x24);
    put_text(&cursor, " x25=");
    put_hex(&cursor, x25);
    put_text(&cursor, " x27=");
    put_hex(&cursor, x27);
    put_text(&cursor, "\n");

    size_t produced = (size_t)(cursor - guard_buffer);
    size_t copy = produced < sizeof guard_last - 1 ? produced : sizeof guard_last - 1;
    memcpy(guard_last, guard_buffer, copy);
    guard_last[copy] = 0;

    if (guard_fd >= 0) {
        ssize_t ignored = write(guard_fd, guard_buffer, produced);
        (void)ignored;
        fsync(guard_fd);
    }
}

// Redirect one faulting store: instead of unwinding, rewrite the base register and resume, so the store
// lands at an address we choose. This is how a controlled fault becomes a write.

static volatile uint64_t guard_redirect = 0;
static volatile int guard_redirected = 0;
static volatile int guard_redirect_mode = 0;

void b27_guard_redirect(uint64_t target) {
    guard_redirect = target;
    guard_redirected = 0;
    guard_redirect_mode = 0;
}

// Mode 1 targets the type-2 evaluator store `str d1, [x19, x9, lsl #3]`: zero the index and move the base,
// so the store lands exactly at the target with the value the document chose.
void b27_guard_redirect_site(uint64_t target) {
    guard_redirect = target;
    guard_redirected = 0;
    guard_redirect_mode = 1;
}

int b27_guard_was_redirected(void) {
    return guard_redirected;
}

static int guard_decode_store(uint32_t insn, int *out_rn, int64_t *out_offset) {
    uint32_t rn = (insn >> 5) & 0x1F;
    if ((insn & 0x3F200000) == 0x39000000) {
        uint32_t size = (insn >> 30) & 0x3;
        *out_rn = (int)rn;
        *out_offset = (int64_t)(((insn >> 10) & 0xFFF) << size);
        return 0;
    }
    if ((insn & 0x3F200C00) == 0x38000000) {
        int32_t imm9 = (int32_t)((insn >> 12) & 0x1FF);
        if (imm9 & 0x100) imm9 -= 0x200;
        *out_rn = (int)rn;
        *out_offset = (int64_t)imm9;
        return 0;
    }
    if ((insn & 0x3F200C00) == 0x38000400 || (insn & 0x3F200C00) == 0x38000C00) {
        int32_t imm9 = (int32_t)((insn >> 12) & 0x1FF);
        if (imm9 & 0x100) imm9 -= 0x200;
        *out_rn = (int)rn;
        *out_offset = (int64_t)imm9;
        return 0;
    }
    return -1;
}

static unsigned char guard_signal_stack[64 * 1024] __attribute__((aligned(16)));

static void guard_handler(int signal_number, siginfo_t *info, void *context) {
    write_record(signal_number, info, context);

    if (guard_redirect != 0 && context != NULL) {
        ucontext_t *uc = (ucontext_t *)context;
        uint64_t pc = uc->uc_mcontext->__ss.__pc;
        uint32_t insn = *(const uint32_t *)(uintptr_t)pc;
        if (guard_redirect_mode == 1) {
            uint64_t target = guard_redirect;
            guard_redirect = 0;
            guard_redirected = 1;
            guard_redirect_mode = 0;
            uc->uc_mcontext->__ss.__x[9] = 0;
            uc->uc_mcontext->__ss.__x[19] = target;
            return;
        }
        int rn = -1;
        int64_t offset = 0;
        if (guard_decode_store(insn, &rn, &offset) == 0 && rn >= 0 && rn < 29) {
            uint64_t target = guard_redirect;
            guard_redirect = 0;
            guard_redirected = 1;
            uc->uc_mcontext->__ss.__x[rn] = (uint64_t)(target - (uint64_t)offset);
            return;
        }
        guard_redirect = 0;
    }

    if (guard_depth > 0) {
        int slot = guard_depth - 1;
        guard_armed[slot] = 0;
        guard_hits++;
        siglongjmp(guard_jump[slot], 1);
    }
    signal(signal_number, SIG_DFL);
    raise(signal_number);
}

int b27_guard_install(const char *path) {
    guard_fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);

    // Deliver the signal on a dedicated stack so a corrupted stack pointer in the
    // guarded code cannot prevent the handler from running and logging the fault.
    stack_t signal_stack;
    memset(&signal_stack, 0, sizeof signal_stack);
    signal_stack.ss_sp = guard_signal_stack;
    signal_stack.ss_size = sizeof guard_signal_stack;
    signal_stack.ss_flags = 0;
    sigaltstack(&signal_stack, NULL);

    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_sigaction = guard_handler;
    action.sa_flags = SA_SIGINFO | SA_NODEFER | SA_ONSTACK;
    sigemptyset(&action.sa_mask);

    const int fatal[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGABRT };
    for (size_t i = 0; i < sizeof fatal / sizeof fatal[0]; i++) {
        sigaction(fatal[i], &action, NULL);
    }
    return guard_fd >= 0 ? 0 : -1;
}

/// Runs one guarded block. Returns 0 when it completed, 1 when a signal was caught.
int b27_guard_run(void (*body)(void *), void *context) {
    if (guard_depth >= GUARD_DEPTH) return 2;
    int slot = guard_depth;
    guard_depth = slot + 1;
    guard_armed[slot] = 1;
    if (sigsetjmp(guard_jump[slot], 1) != 0) {
        guard_armed[slot] = 0;
        guard_depth = slot;
        return 1;
    }
    body(context);
    guard_armed[slot] = 0;
    guard_depth = slot;
    return 0;
}

long b27_guard_hits(void) { return (long)guard_hits; }
void b27_guard_set_phase(int value) { b27_guard_phase = value; }
int b27_guard_get_phase(void) { return b27_guard_phase; }

void b27_guard_note(const char *text) {
    if (guard_fd < 0) return;
    ssize_t ignored = write(guard_fd, text, strlen(text));
    (void)ignored;
}

const char *b27_guard_last(void) { return guard_last; }

// Returns whether CoreGraphics treats the font as bitmap-only (embedded bitmap engine path).
int b27_font_bitmap_only(CGFontRef font) {
    if (font == NULL) {
        return -1;
    }
    return CGFontIsBitmapOnly(font) ? 1 : 0;
}


void b27_guard_log_clear(void) {
    if (guard_fd >= 0) {
        ftruncate(guard_fd, 0);
        lseek(guard_fd, 0, SEEK_SET);
    }
}
