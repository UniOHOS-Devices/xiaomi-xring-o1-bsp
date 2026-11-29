/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * ohos_crt_start.c — Minimal AArch64 Musl Entrypoint with PAC+BTI Property Note
 *
 * Replaces GCC musl `Scrt1.o` / `crti.o` / `crtn.o` which lack `.note.gnu.property`
 * (`NT_GNU_PROPERTY_TYPE_0: BTI, PAC`), causing lld to drop BTI/PAC on PIE/DSO!
 * Compiled with `--target=aarch64-linux-ohos -mbranch-protection=pac-ret+b-key+bti`.
 * ============================================================================ */

#include <stdint.h>

extern int main(int argc, char **argv, char **envp);
extern int __libc_start_main(int (*main_fn)(int, char **, char **),
                             int argc, char **argv,
                             void (*init_fn)(void),
                             void (*fini_fn)(void),
                             void (*ldso_fini)(void));

__attribute__((used, visibility("default")))
void _start_c(long *sp)
{
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    __libc_start_main(main, argc, argv, 0, 0, 0);
}

__asm__(
    ".text\n"
    ".global _start\n"
    ".type _start, %function\n"
    ".balign 16\n"
    "_start:\n"
    "    bti c\n"
    "    mov x29, #0\n"
    "    mov x30, #0\n"
    "    mov x0, sp\n"
    "    and sp, x0, #-16\n"
    "    bl _start_c\n"
    "    brk #1\n"
    ".size _start, .-_start\n"
);
