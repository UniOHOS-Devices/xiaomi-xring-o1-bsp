/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_cl_info_probe - OHOS musl AArch64 PIE OpenCL hardware probe & 16x16 SGEMM verifier.
 *
 * Dynamically loads libOpenCL_impl_rpc.so (or /vendor/lib64/chipsetsdk/libGLES_mali.so),
 * queries Platform + Device metadata, and executes a real 16x16 SGEMM (C = A * B)
 * OpenCL kernel with deterministic CPU golden verification.
 *
 * Strictly zero abort / assert / exit / _exit / fchmod / emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mali_cl_rpc_wire.h"

#define CL_PLATFORM_PROFILE    0x0900u
#define CL_PLATFORM_VERSION    0x0901u
#define CL_PLATFORM_NAME       0x0902u
#define CL_PLATFORM_VENDOR     0x0903u

#define CL_DEVICE_TYPE_GPU               (1ull << 2)
#define CL_DEVICE_TYPE_ALL               0xFFFFFFFFull
#define CL_DEVICE_MAX_COMPUTE_UNITS      0x1002u
#define CL_DEVICE_MAX_WORK_GROUP_SIZE    0x1004u
#define CL_DEVICE_GLOBAL_MEM_SIZE        0x101Fu
#define CL_DEVICE_NAME                   0x102Bu
#define CL_DEVICE_VENDOR                 0x102Cu
#define CL_DRIVER_VERSION                0x102Du
#define CL_DEVICE_VERSION                0x102Fu

#define CL_PROGRAM_BUILD_LOG             0x1183u

#define CL_TRUE                          1u

#define PROBE_TAG "hw-w38-mali-cl-probe-r2-20261124"

struct probe_cl_api {
    void *dl_handle;
    cl_int (*clGetPlatformIDs)(cl_uint, cl_platform_id *, cl_uint *);
    cl_int (*clGetPlatformInfo)(cl_platform_id, cl_platform_info, size_t, void *, size_t *);
    cl_int (*clGetDeviceIDs)(cl_platform_id, cl_device_type, cl_uint, cl_device_id *, cl_uint *);
    cl_int (*clGetDeviceInfo)(cl_device_id, cl_device_info, size_t, void *, size_t *);
    cl_context (*clCreateContext)(const cl_context_properties *, cl_uint, const cl_device_id *,
                                  void (*)(const char *, const void *, size_t, void *), void *, cl_int *);
    cl_int (*clReleaseContext)(cl_context);
    cl_command_queue (*clCreateCommandQueue)(cl_context, cl_device_id, cl_command_queue_properties, cl_int *);
    cl_int (*clReleaseCommandQueue)(cl_command_queue);
    cl_int (*clFinish)(cl_command_queue);
    cl_mem (*clCreateBuffer)(cl_context, cl_mem_flags, size_t, void *, cl_int *);
    cl_int (*clReleaseMemObject)(cl_mem);
    cl_int (*clEnqueueWriteBuffer)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, const void *,
                                   cl_uint, const cl_event *, cl_event *);
    cl_int (*clEnqueueReadBuffer)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, void *,
                                  cl_uint, const cl_event *, cl_event *);
    cl_program (*clCreateProgramWithSource)(cl_context, cl_uint, const char **, const size_t *, cl_int *);
    cl_int (*clBuildProgram)(cl_program, cl_uint, const cl_device_id *, const char *,
                             void (*)(cl_program, void *), void *);
    cl_int (*clGetProgramBuildInfo)(cl_program, cl_device_id, cl_program_build_info,
                                    size_t, void *, size_t *);
    cl_int (*clReleaseProgram)(cl_program);
    cl_kernel (*clCreateKernel)(cl_program, const char *, cl_int *);
    cl_int (*clReleaseKernel)(cl_kernel);
    cl_int (*clSetKernelArg)(cl_kernel, cl_uint, size_t, const void *);
    cl_int (*clEnqueueNDRangeKernel)(cl_command_queue, cl_kernel, cl_uint,
                                     const size_t *, const size_t *, const size_t *,
                                     cl_uint, const cl_event *, cl_event *);
};

#define LOAD_CL_SYM(api, name) do { \
    void *sym_p = dlsym((api)->dl_handle, #name); \
    if (sym_p == NULL) { \
        fprintf(stderr, "ERROR: missing symbol %s\n", #name); \
        return -1; \
    } \
    memcpy(&((api)->name), &sym_p, sizeof(sym_p)); \
} while (0)

static int load_cl_api(struct probe_cl_api *api, const char *lib_path)
{
    memset(api, 0, sizeof(*api));
    api->dl_handle = dlopen(lib_path, RTLD_NOW | RTLD_LOCAL);
    if (api->dl_handle == NULL) {
        fprintf(stderr, "ERROR: dlopen(%s) failed: %s\n", lib_path, dlerror());
        return -1;
    }
    LOAD_CL_SYM(api, clGetPlatformIDs);
    LOAD_CL_SYM(api, clGetPlatformInfo);
    LOAD_CL_SYM(api, clGetDeviceIDs);
    LOAD_CL_SYM(api, clGetDeviceInfo);
    LOAD_CL_SYM(api, clCreateContext);
    LOAD_CL_SYM(api, clReleaseContext);
    LOAD_CL_SYM(api, clCreateCommandQueue);
    LOAD_CL_SYM(api, clReleaseCommandQueue);
    LOAD_CL_SYM(api, clFinish);
    LOAD_CL_SYM(api, clCreateBuffer);
    LOAD_CL_SYM(api, clReleaseMemObject);
    LOAD_CL_SYM(api, clEnqueueWriteBuffer);
    LOAD_CL_SYM(api, clEnqueueReadBuffer);
    LOAD_CL_SYM(api, clCreateProgramWithSource);
    LOAD_CL_SYM(api, clBuildProgram);
    LOAD_CL_SYM(api, clGetProgramBuildInfo);
    LOAD_CL_SYM(api, clReleaseProgram);
    LOAD_CL_SYM(api, clCreateKernel);
    LOAD_CL_SYM(api, clReleaseKernel);
    LOAD_CL_SYM(api, clSetKernelArg);
    LOAD_CL_SYM(api, clEnqueueNDRangeKernel);
    return 0;
}

static void query_plat_str(const struct probe_cl_api *api, cl_platform_id p,
                           cl_platform_info info, char *buf, size_t buflen)
{
    memset(buf, 0, buflen);
    if (api->clGetPlatformInfo(p, info, buflen - 1u, buf, NULL) != CL_SUCCESS || buf[0] == '\0') {
        snprintf(buf, buflen, "unknown");
    }
}

static void query_dev_str(const struct probe_cl_api *api, cl_device_id d,
                          cl_device_info info, char *buf, size_t buflen)
{
    memset(buf, 0, buflen);
    if (api->clGetDeviceInfo(d, info, buflen - 1u, buf, NULL) != CL_SUCCESS || buf[0] == '\0') {
        snprintf(buf, buflen, "unknown");
    }
}

static const char k_sgemm16_src[] =
    "__kernel void sgemm16(__global const float *A,\n"
    "                      __global const float *B,\n"
    "                      __global float *C,\n"
    "                      const int N)\n"
    "{\n"
    "    int row = get_global_id(0);\n"
    "    int col = get_global_id(1);\n"
    "    if (row >= N || col >= N) return;\n"
    "    float acc = 0.0f;\n"
    "    for (int k = 0; k < N; ++k) {\n"
    "        acc += A[row * N + k] * B[k * N + col];\n"
    "    }\n"
    "    C[row * N + col] = acc;\n"
    "}\n";

static int run_sgemm16_check(const struct probe_cl_api *api, cl_device_id dev)
{
    const int N = 16;
    const size_t elems = (size_t)N * (size_t)N;
    const size_t bytes = elems * sizeof(float);

    float A[256];
    float B[256];
    float C_gpu[256];
    float C_ref[256];

    for (int r = 0; r < N; r++) {
        for (int c = 0; c < N; c++) {
            A[r * N + c] = 0.25f * (float)((r + 1) * 3 + (c % 5)) - 2.0f;
            B[r * N + c] = 0.125f * (float)((c + 1) * 2 - (r % 7)) + 0.5f;
            C_gpu[r * N + c] = -9999.0f;
        }
    }
    for (int r = 0; r < N; r++) {
        for (int c = 0; c < N; c++) {
            float acc = 0.0f;
            for (int k = 0; k < N; k++) {
                acc += A[r * N + k] * B[k * N + c];
            }
            C_ref[r * N + c] = acc;
        }
    }

    cl_int err = CL_SUCCESS;
    cl_context ctx = NULL;
    cl_command_queue queue = NULL;
    cl_mem buf_a = NULL;
    cl_mem buf_b = NULL;
    cl_mem buf_c = NULL;
    cl_program prog = NULL;
    cl_kernel kern = NULL;
    int rc = -1;

    ctx = api->clCreateContext(NULL, 1u, &dev, NULL, NULL, &err);
    if (ctx == NULL || err != CL_SUCCESS) {
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clCreateContext rc=%d\n", (int)err);
        goto cleanup;
    }

    queue = api->clCreateCommandQueue(ctx, dev, 0ull, &err);
    if (queue == NULL || err != CL_SUCCESS) {
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clCreateCommandQueue rc=%d\n", (int)err);
        goto cleanup;
    }

    buf_a = api->clCreateBuffer(ctx, CL_MEM_READ_ONLY, bytes, NULL, &err);
    if (buf_a == NULL || err != CL_SUCCESS) {
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clCreateBuffer(A) rc=%d\n", (int)err);
        goto cleanup;
    }
    buf_b = api->clCreateBuffer(ctx, CL_MEM_READ_ONLY, bytes, NULL, &err);
    if (buf_b == NULL || err != CL_SUCCESS) {
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clCreateBuffer(B) rc=%d\n", (int)err);
        goto cleanup;
    }
    buf_c = api->clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, bytes, NULL, &err);
    if (buf_c == NULL || err != CL_SUCCESS) {
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clCreateBuffer(C) rc=%d\n", (int)err);
        goto cleanup;
    }

    err = api->clEnqueueWriteBuffer(queue, buf_a, CL_TRUE, 0u, bytes, A, 0u, NULL, NULL);
    if (err != CL_SUCCESS) {
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clEnqueueWriteBuffer(A) rc=%d\n", (int)err);
        goto cleanup;
    }
    err = api->clEnqueueWriteBuffer(queue, buf_b, CL_TRUE, 0u, bytes, B, 0u, NULL, NULL);
    if (err != CL_SUCCESS) {
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clEnqueueWriteBuffer(B) rc=%d\n", (int)err);
        goto cleanup;
    }

    const char *srcs[1] = { k_sgemm16_src };
    const size_t slens[1] = { sizeof(k_sgemm16_src) - 1u };
    prog = api->clCreateProgramWithSource(ctx, 1u, srcs, slens, &err);
    if (prog == NULL || err != CL_SUCCESS) {
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clCreateProgramWithSource rc=%d\n", (int)err);
        goto cleanup;
    }

    err = api->clBuildProgram(prog, 1u, &dev, "", NULL, NULL);
    if (err != CL_SUCCESS) {
        char blog[1024];
        memset(blog, 0, sizeof(blog));
        (void)api->clGetProgramBuildInfo(prog, dev, CL_PROGRAM_BUILD_LOG,
                                         sizeof(blog) - 1u, blog, NULL);
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clBuildProgram rc=%d log=%s\n",
                (int)err, blog[0] ? blog : "(empty)");
        goto cleanup;
    }

    kern = api->clCreateKernel(prog, "sgemm16", &err);
    if (kern == NULL || err != CL_SUCCESS) {
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clCreateKernel rc=%d\n", (int)err);
        goto cleanup;
    }

    int n_arg = N;
    if ((err = api->clSetKernelArg(kern, 0u, sizeof(cl_mem), &buf_a)) != CL_SUCCESS ||
        (err = api->clSetKernelArg(kern, 1u, sizeof(cl_mem), &buf_b)) != CL_SUCCESS ||
        (err = api->clSetKernelArg(kern, 2u, sizeof(cl_mem), &buf_c)) != CL_SUCCESS ||
        (err = api->clSetKernelArg(kern, 3u, sizeof(int), &n_arg)) != CL_SUCCESS) {
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clSetKernelArg rc=%d\n", (int)err);
        goto cleanup;
    }

    size_t gws[2] = { (size_t)N, (size_t)N };
    err = api->clEnqueueNDRangeKernel(queue, kern, 2u, NULL, gws, NULL, 0u, NULL, NULL);
    if (err != CL_SUCCESS) {
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clEnqueueNDRangeKernel rc=%d\n", (int)err);
        goto cleanup;
    }
    err = api->clFinish(queue);
    if (err != CL_SUCCESS) {
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clFinish rc=%d\n", (int)err);
        goto cleanup;
    }
    err = api->clEnqueueReadBuffer(queue, buf_c, CL_TRUE, 0u, bytes, C_gpu, 0u, NULL, NULL);
    if (err != CL_SUCCESS) {
        fprintf(stderr, "SGEMM_16X16=FAIL stage=clEnqueueReadBuffer rc=%d\n", (int)err);
        goto cleanup;
    }

    double max_abs_err = 0.0;
    int bad_idx = -1;
    for (size_t i = 0; i < elems; i++) {
        double d = fabs((double)C_gpu[i] - (double)C_ref[i]);
        if (d > max_abs_err) {
            max_abs_err = d;
        }
        if (d > 1e-3 && bad_idx < 0) {
            bad_idx = (int)i;
        }
    }

    if (bad_idx >= 0) {
        fprintf(stderr, "SGEMM_16X16=FAIL mismatch_idx=%d gpu=%.6f ref=%.6f max_abs_err=%.6g\n",
                bad_idx, (double)C_gpu[bad_idx], (double)C_ref[bad_idx], max_abs_err);
        rc = -2;
    } else {
        printf("SGEMM_16X16=PASS elems=%zu max_abs_err=%.6g sample_c00=%.4f sample_c15_15=%.4f\n",
               elems, max_abs_err, (double)C_gpu[0], (double)C_gpu[elems - 1u]);
        rc = 0;
    }

cleanup:
    if (kern != NULL) (void)api->clReleaseKernel(kern);
    if (prog != NULL) (void)api->clReleaseProgram(prog);
    if (buf_c != NULL) (void)api->clReleaseMemObject(buf_c);
    if (buf_b != NULL) (void)api->clReleaseMemObject(buf_b);
    if (buf_a != NULL) (void)api->clReleaseMemObject(buf_a);
    if (queue != NULL) (void)api->clReleaseCommandQueue(queue);
    if (ctx != NULL) (void)api->clReleaseContext(ctx);
    return rc;
}

int main(int argc, char **argv)
{
    const char *lib_path = "/vendor/lib64/chipsetsdk/libGLES_mali.so";
    int skip_sgemm = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_cl_info_probe tag=%s\n", PROBE_TAG);
            return 0;
        } else if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
            lib_path = argv[++i];
        } else if (strcmp(argv[i], "--info-only") == 0) {
            skip_sgemm = 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: dijun_cl_info_probe [--version] [--lib <path>] [--info-only]\n");
            return 0;
        }
    }

    struct probe_cl_api api;
    if (load_cl_api(&api, lib_path) != 0) {
        return 2;
    }

    printf("OPENCL_LIB_LOADED=%s tag=%s\n", lib_path, PROBE_TAG);

    cl_platform_id plats[4];
    cl_uint nplat = 0u;
    cl_int rc = api.clGetPlatformIDs(4u, plats, &nplat);
    if (rc != CL_SUCCESS || nplat == 0u) {
        printf("CL_PLATFORMS=0 rc=%d\n", (int)rc);
        dlclose(api.dl_handle);
        return 3;
    }
    printf("CL_PLATFORMS=%u\n", (unsigned)nplat);

    char p_name[128], p_vendor[128], p_ver[128], p_prof[128];
    query_plat_str(&api, plats[0], CL_PLATFORM_NAME, p_name, sizeof(p_name));
    query_plat_str(&api, plats[0], CL_PLATFORM_VENDOR, p_vendor, sizeof(p_vendor));
    query_plat_str(&api, plats[0], CL_PLATFORM_VERSION, p_ver, sizeof(p_ver));
    query_plat_str(&api, plats[0], CL_PLATFORM_PROFILE, p_prof, sizeof(p_prof));
    printf("PLATFORM[0] name=\"%s\" vendor=\"%s\" version=\"%s\" profile=\"%s\"\n",
           p_name, p_vendor, p_ver, p_prof);

    cl_device_id devs[4];
    cl_uint ndev = 0u;
    rc = api.clGetDeviceIDs(plats[0], CL_DEVICE_TYPE_GPU, 4u, devs, &ndev);
    if (rc != CL_SUCCESS || ndev == 0u) {
        rc = api.clGetDeviceIDs(plats[0], CL_DEVICE_TYPE_ALL, 4u, devs, &ndev);
    }
    if (rc != CL_SUCCESS || ndev == 0u) {
        printf("CL_DEVICES=0 rc=%d\n", (int)rc);
        dlclose(api.dl_handle);
        return 4;
    }
    printf("CL_DEVICES=%u\n", (unsigned)ndev);

    char d_name[128], d_vendor[128], d_ver[128], drv_ver[128];
    cl_uint cus = 0u;
    cl_ulong gmem = 0ull;
    size_t max_wg = 0u;
    query_dev_str(&api, devs[0], CL_DEVICE_NAME, d_name, sizeof(d_name));
    query_dev_str(&api, devs[0], CL_DEVICE_VENDOR, d_vendor, sizeof(d_vendor));
    query_dev_str(&api, devs[0], CL_DEVICE_VERSION, d_ver, sizeof(d_ver));
    query_dev_str(&api, devs[0], CL_DRIVER_VERSION, drv_ver, sizeof(drv_ver));
    (void)api.clGetDeviceInfo(devs[0], CL_DEVICE_MAX_COMPUTE_UNITS, sizeof(cus), &cus, NULL);
    (void)api.clGetDeviceInfo(devs[0], CL_DEVICE_GLOBAL_MEM_SIZE, sizeof(gmem), &gmem, NULL);
    (void)api.clGetDeviceInfo(devs[0], CL_DEVICE_MAX_WORK_GROUP_SIZE, sizeof(max_wg), &max_wg, NULL);

    printf("DEVICE[0] name=\"%s\" vendor=\"%s\" cus=%u global_mem_mib=%llu max_wg=%zu version=\"%s\" driver=\"%s\"\n",
           d_name, d_vendor, (unsigned)cus, (unsigned long long)(gmem / (1024ull * 1024ull)),
           max_wg, d_ver, drv_ver);

    int exit_rc = 0;
    if (!skip_sgemm) {
        if (run_sgemm16_check(&api, devs[0]) != 0) {
            exit_rc = 5;
        }
    }

    dlclose(api.dl_handle);
    return exit_rc;
}
