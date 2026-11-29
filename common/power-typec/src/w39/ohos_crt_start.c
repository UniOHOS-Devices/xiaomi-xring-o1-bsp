/* SPDX-License-Identifier: Apache-2.0
 * ohos_crt_start.c - PAC+BTI clean OHOS musl AArch64 PIE startup stub.
 * Preserves GNU_PROPERTY_AARCH64_FEATURE_1_BTI | GNU_PROPERTY_AARCH64_FEATURE_1_PAC
 * without emitting AARCH64_PAC_PLT (avoiding autia1716 SIGILL on Cortex-X925 FEAT_FPAC).
 */
#include <stddef.h>

extern int main(int argc, char **argv, char **envp);
extern int __libc_start_main(int (*main_fn)(int, char **, char **),
                             int argc, char **argv,
                             void (*init)(void), void (*fini)(void),
                             void (*ldso_fini)(void));

__attribute__((visibility("hidden"), used))
void _start_c(long *p)
{
    int argc = (int)p[0];
    char **argv = (char **)(p + 1);
    (void)__libc_start_main(main, argc, argv, NULL, NULL, NULL);
    for (;;) {
        __asm__ volatile("brk #0");
    }
}

__asm__(
    ".text\n"
    ".global _start\n"
    ".type _start, %function\n"
    "_start:\n"
    "    bti c\n"
    "    mov x29, #0\n"
    "    mov x30, #0\n"
    "    mov x0, sp\n"
    "    and sp, x0, #-16\n"
    "    b _start_c\n"
    ".size _start, .-_start\n"
);
