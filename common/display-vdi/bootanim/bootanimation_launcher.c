/* SPDX-License-Identifier: Apache-2.0
 * bootanimation_launcher.c - Wave 4.9B Clean-Room /system/bin/bootanimation Launcher
 *
 * Directly executes UniOHOS native 1440x3200@120fps GLES3 GPU bootanimation:
 *   execl("/sys_prod/etc/bootanimation/uniohos-bootanim", "bootanimation", NULL)
 * WITHOUT setting LD_PRELOAD=libdijun_bootanim_vk.z.so.
 *
 * If uniohos-bootanim cannot be executed (e.g. missing in degraded emergency mount),
 * sets LD_PRELOAD=/sys_prod/etc/bootanimation/libdijun_bootanim_vk.z.so (if readable)
 * and falls back cleanly to /sys_prod/etc/bootanimation/bootanimation-real.bak.
 *
 * Zero fchmod(), zero abort(), zero __thread/__emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DIJUN_PRIMARY_BOOTANIM   "/sys_prod/etc/bootanimation/uniohos-bootanim"
#define DIJUN_FALLBACK_BOOTANIM  "/sys_prod/etc/bootanimation/bootanimation-real.bak"
#define DIJUN_FALLBACK_VK_SHIM   "/sys_prod/etc/bootanimation/libdijun_bootanim_vk.z.so"

#ifndef DIJUN_LAUNCHER_TEST_BUILD
#define DIJUN_LAUNCHER_TEST_BUILD 0
#endif

static void launcher_kmsg_log(const char *kmsg_path, const char *msg)
{
    int fd;
    size_t len;

    if (!msg || !msg[0] || !kmsg_path || !kmsg_path[0]) {
        return;
    }
    len = strlen(msg);
    fd = open(kmsg_path, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t w = write(fd, msg, len);
        (void)w;
        close(fd);
    }
}

static int bootanim_launcher_dispatch(
    const char *primary_bin,
    const char *fallback_bin,
    const char *vk_shim_path,
    const char *kmsg_path,
    int (*exec_fn)(const char *path, const char *arg0))
{
    char kbuf[256];
    int n, e1, e2;

    /* Ensure zero stale LD_PRELOAD before launching native GLES3 uniohos-bootanim */
    (void)unsetenv("LD_PRELOAD");

    n = snprintf(kbuf, sizeof(kbuf),
                 "<6>dijun-bootanim-launcher: exec=%s preload=none pid=%d uid=%u\n",
                 primary_bin, (int)getpid(), (unsigned)getuid());
    if (n > 0) {
        launcher_kmsg_log(kmsg_path, kbuf);
    }

    if (exec_fn == NULL) {
        (void)execl(primary_bin, "bootanimation", (char *)NULL);
    } else if (exec_fn(primary_bin, "bootanimation") == 0) {
        return 0;
    }
    e1 = errno;

    /* Zero-risk automatic fallback to bootanimation-real.bak + Plan A cust_bootpic.zip */
    if (vk_shim_path && access(vk_shim_path, R_OK) == 0) {
        (void)setenv("LD_PRELOAD", vk_shim_path, 1);
    }
    n = snprintf(kbuf, sizeof(kbuf),
                 "<4>dijun-bootanim-launcher: primary-fail path=%s errno=%d fallback=%s\n",
                 primary_bin, e1, fallback_bin);
    if (n > 0) {
        launcher_kmsg_log(kmsg_path, kbuf);
    }

    if (exec_fn == NULL) {
        (void)execl(fallback_bin, "bootanimation", (char *)NULL);
    } else if (exec_fn(fallback_bin, "bootanimation") == 0) {
        return 0;
    }
    e2 = errno;

    n = snprintf(kbuf, sizeof(kbuf),
                 "<3>dijun-bootanim-launcher: fallback-fail path=%s errno=%d\n",
                 fallback_bin, e2);
    if (n > 0) {
        launcher_kmsg_log(kmsg_path, kbuf);
    }
    return 127;
}

#if !DIJUN_LAUNCHER_TEST_BUILD
int main(int argc, char **argv, char **envp)
{
    (void)argc;
    (void)argv;
    (void)envp;
    return bootanim_launcher_dispatch(
        DIJUN_PRIMARY_BOOTANIM,
        DIJUN_FALLBACK_BOOTANIM,
        DIJUN_FALLBACK_VK_SHIM,
        "/dev/kmsg",
        NULL);
}
#endif
