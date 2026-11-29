/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_hw_mem.c - Per-Session Private memmap_fd (MEMMAP_IOVA) & 34-Slot
 *                      External OH_NativeBuffer DMA-BUF Zero-Copy Pool
 *
 * Task: W44-VPU-V2-IMPL (100% pure offline NO_LOCK)
 *
 * Mitigates xring_vpu_memmap/memmap.c:164-179 kernel race & fd-key cache hazard:
 *   1. Every session opens its own dedicated `sess->memmap_fd`.
 *   2. Every MEMMAP_IOVA / MEMUNMAP_IOVA ioctl is strictly serialized under leaf
 *      lock `sess->buf_mu` (never calling VPU APIs while holding `sess->buf_mu`).
 *   3. `MEMUNMAP_IOVA` is ALWAYS executed BEFORE `close(local_fd)`.
 *   4. On RESOLUTION_CHANGED / UNREG_OUT_POOL, Step 3 (`InputQueueReset` via
 *      VCDecSetInfo + VCDecGetBufferInfo) is strictly completed BEFORE Step 4
 *      (`MEMUNMAP_IOVA` + `close(local_fd)`).
 * ============================================================================ */

#define _GNU_SOURCE

#include "dijun_vpu_hw_core.h"

#include <sys/stat.h>

int dijun_vpu_hw_mem_open_session(struct dijun_vpu_hw_session *sess)
{
    if (!sess || !sess->ctx) return -EINVAL;
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        sess->ext_out_pool[i].state = EXT_BUF_FREE;
        sess->ext_out_pool[i].local_fd = -1;
    }
    for (uint32_t i = 0u; i < DIJUN_VPU_ENC_IOVA_CACHE_CAP; i++) {
        sess->enc_iova_cache[i].valid = 0;
        sess->enc_iova_cache[i].dup_fd = -1;
    }
    sess->memmap_fd = sess->ctx->sys_ops.open_fn("/dev/xring_vpu_memmap", O_RDWR | O_CLOEXEC);
    return 0;
}

int dijun_vpu_hw_mem_map_iova(struct dijun_vpu_hw_session *sess, int dmabuf_fd,
                              int flag, size_t size, uint64_t *out_iova)
{
    (void)size;
    if (!sess || !sess->ctx || dmabuf_fd < 0 || !out_iova) return -EINVAL;
    *out_iova = 0u;

    int rc = -EOPNOTSUPP;
    pthread_mutex_lock(&sess->buf_mu);
    if (sess->memmap_fd >= 0) {
        rc = dijun_vpu_memmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                            dmabuf_fd, flag, out_iova);
    }
    pthread_mutex_unlock(&sess->buf_mu);
    return (rc == 0 && *out_iova != 0u) ? 0 : -EOPNOTSUPP;
}

void dijun_vpu_hw_mem_unmap_iova(struct dijun_vpu_hw_session *sess, int dmabuf_fd,
                                 int flag, uint64_t iova)
{
    if (!sess || !sess->ctx || dmabuf_fd < 0 || iova == 0u) return;
    pthread_mutex_lock(&sess->buf_mu);
    if (sess->memmap_fd >= 0) {
        (void)dijun_vpu_memunmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                               dmabuf_fd, flag, iova);
    }
    pthread_mutex_unlock(&sess->buf_mu);
}

static void unmap_and_close_slot_locked(struct dijun_vpu_hw_session *sess,
                                        struct dijun_ext_out_slot *slot)
{
    if (!slot || slot->state == EXT_BUF_FREE) return;
    if (slot->local_fd >= 0 && slot->iova != 0u && sess->memmap_fd >= 0) {
        (void)dijun_vpu_memunmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                               slot->local_fd, DIJUN_VPU_MEMMAP_FLAG_DEC,
                                               slot->iova);
    }
    if (slot->local_fd >= 0) {
        close(slot->local_fd);
    }
    memset(slot, 0, sizeof(*slot));
    slot->local_fd = -1;
    slot->state = EXT_BUF_FREE;
}

static void flush_enc_cache_locked(struct dijun_vpu_hw_session *sess)
{
    for (uint32_t i = 0u; i < DIJUN_VPU_ENC_IOVA_CACHE_CAP; i++) {
        struct dijun_enc_iova_cache_slot *cs = &sess->enc_iova_cache[i];
        if (!cs->valid) continue;
        /* Invariant: MEMUNMAP_IOVA strictly precedes close(dup_fd)! */
        if (cs->dup_fd >= 0 && cs->iova != 0u && sess->memmap_fd >= 0) {
            (void)dijun_vpu_memunmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                                   cs->dup_fd, cs->flag, cs->iova);
        }
        if (cs->dup_fd >= 0) {
            close(cs->dup_fd);
        }
        memset(cs, 0, sizeof(*cs));
        cs->dup_fd = -1;
    }
}

void dijun_vpu_hw_mem_flush_enc_cache(struct dijun_vpu_hw_session *sess)
{
    if (!sess || !sess->ctx) return;
    pthread_mutex_lock(&sess->buf_mu);
    flush_enc_cache_locked(sess);
    pthread_mutex_unlock(&sess->buf_mu);
}

/* 16-slot LRU encoder DMA-BUF IOVA cache keyed by (st_dev, st_ino, flag):
 * Eliminates per-frame SMMU TLB map/unmap storm at 4K60 while strictly unmapping
 * BEFORE closing cached dup_fd on LRU eviction, flush, or session teardown. */
int dijun_vpu_hw_mem_map_enc_cached(struct dijun_vpu_hw_session *sess, int dmabuf_fd,
                                    int flag, size_t size, uint64_t *out_iova)
{
    if (!sess || !sess->ctx || dmabuf_fd < 0 || !out_iova) return -EINVAL;
    *out_iova = 0u;

    struct stat st;
    if (fstat(dmabuf_fd, &st) != 0 || st.st_ino == 0u) {
        return -EOPNOTSUPP;
    }
    uint64_t dev_id = (uint64_t)st.st_dev;
    uint64_t ino_id = (uint64_t)st.st_ino;

    pthread_mutex_lock(&sess->buf_mu);
    if (sess->memmap_fd < 0) {
        pthread_mutex_unlock(&sess->buf_mu);
        return -EOPNOTSUPP;
    }

    for (uint32_t i = 0u; i < DIJUN_VPU_ENC_IOVA_CACHE_CAP; i++) {
        struct dijun_enc_iova_cache_slot *cs = &sess->enc_iova_cache[i];
        if (cs->valid && cs->dev_id == dev_id && cs->ino_id == ino_id &&
            cs->flag == flag && cs->size >= size && cs->iova != 0u) {
            cs->last_seq = ++sess->enc_iova_seq;
            *out_iova = cs->iova;
            pthread_mutex_unlock(&sess->buf_mu);
            return 0;
        }
    }

    int dup_fd = fcntl(dmabuf_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        pthread_mutex_unlock(&sess->buf_mu);
        return -errno;
    }

    uint64_t iova = 0u;
    if (dijun_vpu_memmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                       dup_fd, flag, &iova) != 0 || iova == 0u) {
        close(dup_fd);
        pthread_mutex_unlock(&sess->buf_mu);
        return -EOPNOTSUPP;
    }

    int target = -1;
    uint64_t oldest_seq = UINT64_MAX;
    for (uint32_t i = 0u; i < DIJUN_VPU_ENC_IOVA_CACHE_CAP; i++) {
        if (!sess->enc_iova_cache[i].valid) {
            target = (int)i;
            break;
        }
        if (sess->enc_iova_cache[i].last_seq < oldest_seq) {
            oldest_seq = sess->enc_iova_cache[i].last_seq;
            target = (int)i;
        }
    }
    if (target >= 0) {
        struct dijun_enc_iova_cache_slot *cs = &sess->enc_iova_cache[target];
        if (cs->valid) {
            if (cs->dup_fd >= 0 && cs->iova != 0u) {
                (void)dijun_vpu_memunmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                                       cs->dup_fd, cs->flag, cs->iova);
            }
            if (cs->dup_fd >= 0) close(cs->dup_fd);
        }
        cs->valid = 1;
        cs->dev_id = dev_id;
        cs->ino_id = ino_id;
        cs->size = (st.st_size > 0 && (size_t)st.st_size > size) ? (size_t)st.st_size : size;
        cs->flag = flag;
        cs->dup_fd = dup_fd;
        cs->iova = iova;
        cs->last_seq = ++sess->enc_iova_seq;
    } else {
        (void)dijun_vpu_memunmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                               dup_fd, flag, iova);
        close(dup_fd);
        pthread_mutex_unlock(&sess->buf_mu);
        return -ENOSPC;
    }

    *out_iova = iova;
    pthread_mutex_unlock(&sess->buf_mu);
    return 0;
}

void dijun_vpu_hw_mem_close_session(struct dijun_vpu_hw_session *sess)
{
    if (!sess || !sess->ctx) return;
    pthread_mutex_lock(&sess->buf_mu);
    flush_enc_cache_locked(sess);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        unmap_and_close_slot_locked(sess, &sess->ext_out_pool[i]);
    }
    if (sess->memmap_fd >= 0) {
        sess->ctx->sys_ops.close_fn(sess->memmap_fd);
        sess->memmap_fd = -1;
    }
    pthread_mutex_unlock(&sess->buf_mu);
}

uint32_t dijun_vpu_hw_mem_count_avail_dec_slots(struct dijun_vpu_hw_session *sess)
{
    if (!sess) return 0u;
    uint32_t cnt = 0u;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        const struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->pool_gen == sess->active_pool_gen &&
            (sl->state == EXT_BUF_IN_DECODER || sl->state == EXT_BUF_REGISTERED)) {
            cnt++;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
    return cnt;
}

int dijun_vpu_hw_mem_validate_ext_pool_for_hdrs(struct dijun_vpu_hw_session *sess,
                                                uint64_t next_buf_size,
                                                uint32_t req_buf_num,
                                                uint32_t *out_valid_slots,
                                                uint32_t *out_min_slot_size)
{
    if (out_valid_slots) *out_valid_slots = 0u;
    if (out_min_slot_size) *out_min_slot_size = 0u;
    if (!sess) return -EINVAL;

    uint32_t eff_req_num = (req_buf_num > 0u) ? req_buf_num : 1u;
    uint32_t active_slots = 0u;
    uint32_t valid_slots = 0u;
    uint32_t undersized = 0u;
    uint32_t min_sz = 0u;

    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        const struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->pool_gen != sess->active_pool_gen) continue;
        if (sl->state != EXT_BUF_REGISTERED &&
            sl->state != EXT_BUF_IN_DECODER &&
            sl->state != EXT_BUF_OWNED_BY_CLIENT) {
            continue;
        }
        active_slots++;
        if (min_sz == 0u || sl->size < min_sz) min_sz = sl->size;
        if (next_buf_size > 0u && (uint64_t)sl->size < next_buf_size) {
            undersized++;
            continue;
        }
        if (sl->local_fd >= 0 && sl->iova != 0u) {
            valid_slots++;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);

    if (out_valid_slots) *out_valid_slots = valid_slots;
    if (out_min_slot_size) *out_min_slot_size = min_sz;

    if (undersized > 0u) return -ENOSPC;
    if (active_slots == 0u || valid_slots < eff_req_num) return -ERANGE;
    return 0;
}

/* W48-P2: Detach all SMMU IOVA mappings AFTER VC8000D instance release, while keeping
 * active-generation local_fds open so internal DWL DPB fallback can crop-copy into them. */
void dijun_vpu_hw_mem_detach_iova_for_fallback(struct dijun_vpu_hw_session *sess)
{
    if (!sess || !sess->ctx) return;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state == EXT_BUF_FREE) continue;
        if (sl->local_fd >= 0 && sl->iova != 0u && sess->memmap_fd >= 0) {
            (void)dijun_vpu_memunmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd,
                                                   sl->local_fd, DIJUN_VPU_MEMMAP_FLAG_DEC,
                                                   sl->iova);
        }
        sl->iova = 0u;
        memset(&sl->dwl_desc, 0, sizeof(sl->dwl_desc));
        memset(sl->saved_dec_pic, 0, sizeof(sl->saved_dec_pic));
        sl->consumed_called = 1;
        if (sl->state == EXT_BUF_RETIRING || sl->pool_gen != sess->active_pool_gen) {
            if (sl->local_fd >= 0) close(sl->local_fd);
            memset(sl, 0, sizeof(*sl));
            sl->local_fd = -1;
            sl->state = EXT_BUF_FREE;
        } else if (sl->state == EXT_BUF_IN_DECODER) {
            sl->state = EXT_BUF_REGISTERED;
            sl->refcnt = 1u;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
}

int dijun_vpu_hw_mem_acquire_fallback_slot(struct dijun_vpu_hw_session *sess,
                                           int *out_dup_fd,
                                           uint32_t *out_pool_gen,
                                           uint32_t *out_buf_id,
                                           uint32_t *out_size,
                                           uint32_t *out_stride_bytes,
                                           uint32_t *out_color_format)
{
    if (out_dup_fd) *out_dup_fd = -1;
    if (!sess || !out_dup_fd) return -EINVAL;

    int rc = -ENOSPC;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->pool_gen == sess->active_pool_gen &&
            sl->state == EXT_BUF_REGISTERED &&
            sl->local_fd >= 0) {
            int dfd = fcntl(sl->local_fd, F_DUPFD_CLOEXEC, 0);
            if (dfd < 0) {
                rc = -errno;
                break;
            }
            sl->state = EXT_BUF_OWNED_BY_CLIENT;
            sl->refcnt = 2u;
            sl->consumed_called = 1;
            *out_dup_fd = dfd;
            if (out_pool_gen) *out_pool_gen = sl->pool_gen;
            if (out_buf_id) *out_buf_id = sl->buf_id;
            if (out_size) *out_size = sl->size;
            if (out_stride_bytes) *out_stride_bytes = sl->stride_bytes;
            if (out_color_format) *out_color_format = sl->color_format;
            rc = 0;
            break;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
    return rc;
}

void dijun_vpu_hw_mem_release_fallback_slot_on_err(struct dijun_vpu_hw_session *sess,
                                                   uint32_t pool_gen,
                                                   uint32_t buf_id)
{
    if (!sess) return;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state == EXT_BUF_OWNED_BY_CLIENT &&
            sl->pool_gen == pool_gen && sl->buf_id == buf_id) {
            sl->state = (sl->pool_gen == sess->active_pool_gen)
                            ? EXT_BUF_REGISTERED
                            : EXT_BUF_RETIRING;
            sl->refcnt = 1u;
            break;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
}

int dijun_vpu_hw_mem_feed_registered_to_dec(struct dijun_vpu_hw_session *sess)
{
    if (!sess || !sess->ctx || !sess->hw_dec_inst || !sess->ctx->hw_ops.vcdec_add_buffer) {
        return 0;
    }
    int added = 0;
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_dwl_linear_mem desc_copy;
        int need_add = 0;

        pthread_mutex_lock(&sess->buf_mu);
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state == EXT_BUF_REGISTERED && sl->pool_gen == sess->active_pool_gen) {
            desc_copy = sl->dwl_desc;
            need_add = 1;
        }
        pthread_mutex_unlock(&sess->buf_mu);

        if (!need_add) continue;

        /* Call VCDecAddBuffer OUTSIDE sess->buf_mu (holding only sess->op_mu) */
        int32_t aret = sess->ctx->hw_ops.vcdec_add_buffer(sess->hw_dec_inst, &desc_copy);
        pthread_mutex_lock(&sess->buf_mu);
        if (sl->state == EXT_BUF_REGISTERED && sl->pool_gen == sess->active_pool_gen) {
            if (aret >= 0) {
                sl->dwl_desc = desc_copy;
                sl->state = EXT_BUF_IN_DECODER;
                added++;
            } else {
                dijun_vpu_hw_logf(sess->ctx, "vcdec_add_buffer failed(feed) aret=%d bid=%u sz=%u %ux%u sb=%u",
                                  aret, sl->buf_id, sl->size,
                                  sess->width, sess->height, sl->stride_bytes);
                unmap_and_close_slot_locked(sess, sl);
            }
        }
        pthread_mutex_unlock(&sess->buf_mu);
    }
    return added;
}

struct dijun_ext_out_slot *dijun_vpu_hw_mem_claim_decoded_slot(struct dijun_vpu_hw_session *sess,
                                                               uint64_t luma_ba)
{
    if (!sess || luma_ba == 0u) return NULL;
    struct dijun_ext_out_slot *found = NULL;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if ((sl->state == EXT_BUF_IN_DECODER || sl->state == EXT_BUF_RETIRING) &&
            sl->iova == luma_ba) {
            sl->state = (sl->pool_gen == sess->active_pool_gen)
                            ? EXT_BUF_OWNED_BY_CLIENT
                            : EXT_BUF_RETIRING;
            sl->refcnt = 2u;
            sl->consumed_called = 0;
            found = sl;
            break;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
    return found;
}

void dijun_vpu_hw_mem_mark_gen_retiring(struct dijun_vpu_hw_session *sess, uint32_t old_gen)
{
    if (!sess) return;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state != EXT_BUF_FREE && sl->pool_gen == old_gen) {
            if (sl->state == EXT_BUF_IN_DECODER || sl->state == EXT_BUF_REGISTERED) {
                sl->consumed_called = 1;
            }
            sl->state = EXT_BUF_RETIRING;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
}

int dijun_vpu_hw_reg_out_buf(struct dijun_vpu_hw_session *sess,
                             const struct dijun_vpu_reg_buf_req *req,
                             int dmabuf_fd)
{
    if (!sess || !sess->ctx || !req || dmabuf_fd < 0 || sess->is_encoder) {
        return -EINVAL;
    }

    pthread_mutex_lock(&sess->op_mu);
    uint32_t ref_w = sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width;
    uint32_t ref_h = sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height;
    int is_10bit = dijun_vpu_fmt_is_p010(req->color_format) ? 1 : 0;
    int want_afbc = (req->flags & DIJUN_VPU_FLAG_AFBC_OUT) ? 1 : 0;

    if (want_afbc) {
        /* SPEC §5.2.(4) HW_AFBC admission check */
        if ((sess->ctx->cached_caps.dec_caps_mask & DIJUN_VPU_CAP_DEC_PP0_AFBC) == 0u ||
            ref_w > 8192u || ref_h > 8192u || (ref_w & 7u) != 0u || (ref_h & 7u) != 0u) {
            pthread_mutex_unlock(&sess->op_mu);
            return -EOPNOTSUPP;
        }
        uint64_t min_afbc = dijun_vpu_calc_afbc_min_bytes(ref_w, ref_h, is_10bit, NULL, NULL);
        if ((uint64_t)req->size < min_afbc) {
            pthread_mutex_unlock(&sess->op_mu);
            return -ENOSPC;
        }
    } else {
        uint32_t bpp = is_10bit ? 2u : 1u;
        uint32_t min_sb = ref_w * bpp;
        if (req->stride_bytes < min_sb) {
            pthread_mutex_unlock(&sess->op_mu);
            return -EINVAL;
        }
        uint32_t hw_sh = (ref_h + 15u) & ~15u;
        uint32_t sh = (req->slice_height >= hw_sh) ? req->slice_height : hw_sh;
        uint32_t cs = req->chroma_stride ? req->chroma_stride : req->stride_bytes;
        uint64_t min_lin = (uint64_t)req->stride_bytes * (uint64_t)sh +
                           (uint64_t)cs * (uint64_t)((hw_sh + 1u) / 2u);
        uint64_t min_vis = (uint64_t)req->stride_bytes * (uint64_t)ref_h +
                           (uint64_t)cs * (uint64_t)((ref_h + 1u) / 2u);
        if ((req->stride_bytes % 64u) != 0u || (uint64_t)req->size < min_lin) {
            /* VPU-BUG-04: If mid-stream dynamic resolution change (after HDRS_RDY)
             * reconfigures Port 1 onto non-64B portrait stride (e.g. 720x1280) or
             * tight height buffers, seamlessly activate internal DWL DPB repack! */
            if (sess->hw_dec_seq_w != 0u && (uint64_t)req->size >= min_vis) {
                sess->ext_fallback_active = 1;
            } else {
                pthread_mutex_unlock(&sess->op_mu);
                return ((req->stride_bytes % 64u) != 0u) ? -EINVAL : -ENOSPC;
            }
        }
    }

    int is_fallback = sess->ext_fallback_active ? 1 : 0;
    if (is_fallback && want_afbc) {
        pthread_mutex_unlock(&sess->op_mu);
        return -EOPNOTSUPP;
    }

    int dup_fd = fcntl(dmabuf_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        pthread_mutex_unlock(&sess->op_mu);
        return -errno;
    }

    int slot_idx = -1;
    uint64_t iova = 0u;
    struct dijun_dwl_linear_mem desc_copy;
    memset(&desc_copy, 0, sizeof(desc_copy));

    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        if (sess->ext_out_pool[i].state != EXT_BUF_FREE &&
            sess->ext_out_pool[i].pool_gen == req->pool_gen &&
            sess->ext_out_pool[i].buf_id == req->buf_id) {
            pthread_mutex_unlock(&sess->buf_mu);
            close(dup_fd);
            pthread_mutex_unlock(&sess->op_mu);
            return -EEXIST;
        }
        if (slot_idx < 0 && sess->ext_out_pool[i].state == EXT_BUF_FREE) {
            slot_idx = (int)i;
        }
    }
    if (slot_idx < 0 || (!is_fallback && sess->memmap_fd < 0)) {
        pthread_mutex_unlock(&sess->buf_mu);
        close(dup_fd);
        pthread_mutex_unlock(&sess->op_mu);
        return (slot_idx < 0) ? -ENOSPC : -ENODEV;
    }

    if (!is_fallback) {
        if (dijun_vpu_memmap_iova_with_ops(&sess->ctx->sys_ops, sess->memmap_fd, dup_fd,
                                           DIJUN_VPU_MEMMAP_FLAG_DEC, &iova) != 0 ||
            iova < 0x40u || (iova & 0xfu) != 0u) {
            pthread_mutex_unlock(&sess->buf_mu);
            close(dup_fd);
            pthread_mutex_unlock(&sess->op_mu);
            return -EOPNOTSUPP;
        }
    }

    struct dijun_ext_out_slot *sl = &sess->ext_out_pool[slot_idx];
    memset(sl, 0, sizeof(*sl));
    sl->state = EXT_BUF_REGISTERED;
    sl->pool_gen = req->pool_gen;
    sl->buf_id = req->buf_id;
    sl->refcnt = 1u;
    sl->local_fd = dup_fd;
    sl->iova = iova;
    sl->size = req->size;
    sl->stride_bytes = req->stride_bytes;
    sl->chroma_stride = req->chroma_stride ? req->chroma_stride : req->stride_bytes;
    uint32_t hw_sh_store = (ref_h + 15u) & ~15u;
    sl->slice_height = (req->slice_height >= hw_sh_store) ? req->slice_height : hw_sh_store;
    sl->color_format = req->color_format;
    sl->flags = req->flags;

    if (!is_fallback) {
        /* SwCheckBufferValid @ 0x5ed70: virtual_address = NULL (ZERO Sidecar CPU mmap!) */
        sl->dwl_desc.virtual_address = NULL;
        sl->dwl_desc.bus_address = iova;
        sl->dwl_desc.size = req->size;
        sl->dwl_desc.logical_size = req->size;
        sl->dwl_desc.mem_type = DIJUN_DWL_MEM_TYPE_DPB;
        sl->dwl_desc.dma_buf_fd = dup_fd;
        desc_copy = sl->dwl_desc;
    } else {
        sl->consumed_called = 1;
    }
    pthread_mutex_unlock(&sess->buf_mu);

    sess->active_pool_gen = req->pool_gen;
    sess->ext_stride_bytes = sl->stride_bytes;
    sess->ext_chroma_stride = sl->chroma_stride;
    sess->ext_slice_height = sl->slice_height;
    sess->ext_color_format = sl->color_format;
    if (is_fallback) {
        sess->ext_pool_mode = 0;
        sess->ext_afbc_active = 0;
        pthread_mutex_unlock(&sess->op_mu);
        return 0;
    }

    sess->ext_pool_mode = 1;
    sess->ext_afbc_active = want_afbc;

    int rc = 0;
    if (sess->hw_dec_info_set && sess->hw_dec_inst && sess->ctx->hw_ops.vcdec_add_buffer) {
        if (sess->ctx->hw_ops.vcdec_set_out_buf_info) {
            uint8_t obuf_fmt[80];
            memset(obuf_fmt, 0, sizeof(obuf_fmt));
            (void)sess->ctx->hw_ops.vcdec_set_out_buf_info(sess->hw_dec_inst, &desc_copy, obuf_fmt);
        }
        int32_t aret = sess->ctx->hw_ops.vcdec_add_buffer(sess->hw_dec_inst, &desc_copy);
        pthread_mutex_lock(&sess->buf_mu);
        if (aret < 0) {
            dijun_vpu_hw_logf(sess->ctx, "vcdec_add_buffer failed(reg) aret=%d bid=%u sz=%u %ux%u sb=%u",
                              aret, sl->buf_id, sl->size,
                              sess->width, sess->height, sl->stride_bytes);
            unmap_and_close_slot_locked(sess, sl);
            rc = -EIO;
        } else {
            sl->dwl_desc = desc_copy;
            sl->state = EXT_BUF_IN_DECODER;
        }
        pthread_mutex_unlock(&sess->buf_mu);
    }

    pthread_mutex_unlock(&sess->op_mu);
    return rc;
}

int dijun_vpu_hw_return_out_buf(struct dijun_vpu_hw_session *sess,
                                uint32_t pool_gen, uint32_t buf_id)
{
    if (!sess || !sess->ctx || sess->is_encoder) return -EINVAL;

    pthread_mutex_lock(&sess->op_mu);
    uint8_t pic_copy[DIJUN_VCDEC_PIC_PPU_SIZE];
    int call_consumed = 0;
    int found = 0;

    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state == EXT_BUF_FREE || sl->pool_gen != pool_gen || sl->buf_id != buf_id) {
            continue;
        }
        found = 1;
        if (sess->ext_fallback_active) {
            if (sl->state == EXT_BUF_OWNED_BY_CLIENT && sl->pool_gen == sess->active_pool_gen) {
                sl->state = EXT_BUF_REGISTERED;
                sl->refcnt = 1u;
                sl->consumed_called = 1;
            } else if (sl->state == EXT_BUF_RETIRING) {
                unmap_and_close_slot_locked(sess, sl);
            }
            break;
        }
        if (sl->state == EXT_BUF_OWNED_BY_CLIENT && sl->pool_gen == sess->active_pool_gen) {
            memcpy(pic_copy, sl->saved_dec_pic, sizeof(pic_copy));
            sl->state = EXT_BUF_IN_DECODER;
            sl->refcnt = 1u;
            sl->consumed_called = 1;
            call_consumed = 1;
        } else if (sl->state == EXT_BUF_RETIRING) {
            if (sess->ext_iq_reset_done) {
                unmap_and_close_slot_locked(sess, sl);
            } else {
                if (!sl->consumed_called) {
                    memcpy(pic_copy, sl->saved_dec_pic, sizeof(pic_copy));
                    sl->consumed_called = 1;
                    call_consumed = 1;
                }
                sl->refcnt = 1u;
            }
        }
        break;
    }
    pthread_mutex_unlock(&sess->buf_mu);

    int rc = found ? 0 : -ENOENT;
    if (call_consumed && sess->hw_dec_inst && sess->ctx->hw_ops.vcdec_pic_consumed) {
        (void)sess->ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, pic_copy);
    }
    pthread_mutex_unlock(&sess->op_mu);
    return rc;
}

/* SPEC §3.3.(2) Step 3 + Step 4:
 *   Step 3: Return any unconsumed pictures & synchronously reset hardware InputQueue
 *           via VCDecSetInfo + VCDecGetBufferInfo so VCMD holds ZERO old IOVAs.
 *   Step 4: ONLY after Step 3 completes, MEMUNMAP_IOVA -> close(local_fd) under buf_mu! */
int dijun_vpu_hw_unreg_out_pool(struct dijun_vpu_hw_session *sess, uint32_t pool_gen)
{
    if (!sess || !sess->ctx || sess->is_encoder) return -EINVAL;

    pthread_mutex_lock(&sess->op_mu);

    if (sess->ext_fallback_active) {
        int unmapped_fb = 0;
        pthread_mutex_lock(&sess->buf_mu);
        for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
            struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
            if (sl->state != EXT_BUF_FREE &&
                (pool_gen == 0xFFFFFFFFu || sl->pool_gen == pool_gen)) {
                unmap_and_close_slot_locked(sess, sl);
                unmapped_fb++;
            }
        }
        pthread_mutex_unlock(&sess->buf_mu);
        pthread_mutex_unlock(&sess->op_mu);
        return unmapped_fb;
    }

    /* Step 3a: Ensure all borrowed slots in target pool_gen have completed VCDecPictureConsumed */
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        uint8_t pic_copy[DIJUN_VCDEC_PIC_PPU_SIZE];
        int need_consume = 0;

        pthread_mutex_lock(&sess->buf_mu);
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state != EXT_BUF_FREE &&
            (pool_gen == 0xFFFFFFFFu || sl->pool_gen == pool_gen)) {
            if ((sl->state == EXT_BUF_OWNED_BY_CLIENT || sl->state == EXT_BUF_RETIRING) &&
                !sl->consumed_called) {
                memcpy(pic_copy, sl->saved_dec_pic, sizeof(pic_copy));
                sl->consumed_called = 1;
                need_consume = 1;
            }
            sl->state = EXT_BUF_RETIRING;
        }
        pthread_mutex_unlock(&sess->buf_mu);

        if (need_consume && sess->hw_dec_inst && sess->ctx->hw_ops.vcdec_pic_consumed) {
            (void)sess->ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, pic_copy);
        }
    }

    /* Step 3b: Synchronously reset hardware InputQueue BEFORE any MEMUNMAP_IOVA! */
    int reset_rc = dijun_vpu_hw_dec_reset_iq_for_reconfig(sess);
    if (reset_rc != 0) {
        pthread_mutex_unlock(&sess->op_mu);
        return reset_rc;
    }
    sess->ext_iq_reset_done = 1;

    /* Step 4: Safe MEMUNMAP_IOVA -> close(local_fd) -> FREE under sess->buf_mu */
    int unmapped = 0;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state != EXT_BUF_FREE &&
            (pool_gen == 0xFFFFFFFFu || sl->pool_gen == pool_gen)) {
            unmap_and_close_slot_locked(sess, sl);
            unmapped++;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);

    pthread_mutex_unlock(&sess->op_mu);
    return unmapped;
}
