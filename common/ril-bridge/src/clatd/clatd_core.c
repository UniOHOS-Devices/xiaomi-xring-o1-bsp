/* SPDX-License-Identifier: Apache-2.0
 * clatd_core.c - Wave 4.9B Track 5 Stateless 464XLAT (RFC 6877 / RFC 7915 / RFC 7050) Core Engine
 */
#define _GNU_SOURCE
#include "clatd_core.h"

#include <arpa/inet.h>
#include <errno.h>
#include <string.h>

uint32_t clatd_csum_partial(const void *buf, size_t len, uint32_t sum)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t i = 0u;
    while (i + 1u < len) {
        uint16_t w = (uint16_t)(((uint16_t)p[i] << 8) | (uint16_t)p[i + 1u]);
        sum += w;
        i += 2u;
    }
    if (i < len) {
        sum += (uint16_t)((uint16_t)p[i] << 8);
    }
    return sum;
}

uint16_t clatd_csum_fold(uint32_t sum)
{
    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFu);
}

uint16_t clatd_ipv4_header_csum(const void *iphdr, size_t ihl_bytes)
{
    uint32_t sum = clatd_csum_partial(iphdr, ihl_bytes, 0u);
    return htons(clatd_csum_fold(sum));
}

static uint32_t csum_pseudo_v4(const struct in_addr *src, const struct in_addr *dst,
                               uint8_t proto, uint16_t l4_len)
{
    uint32_t sum = 0u;
    sum = clatd_csum_partial(src, 4u, sum);
    sum = clatd_csum_partial(dst, 4u, sum);
    sum += (uint16_t)proto;
    sum += l4_len;
    return sum;
}

static uint32_t csum_pseudo_v6(const struct in6_addr *src, const struct in6_addr *dst,
                               uint8_t nxt_hdr, uint32_t l4_len)
{
    uint32_t sum = 0u;
    sum = clatd_csum_partial(src, 16u, sum);
    sum = clatd_csum_partial(dst, 16u, sum);
    sum += (uint16_t)((l4_len >> 16) & 0xFFFFu);
    sum += (uint16_t)(l4_len & 0xFFFFu);
    sum += (uint16_t)nxt_hdr;
    return sum;
}

/* Incremental transport checksum update from old pseudo-header sum to new pseudo-header sum */
static uint16_t csum_update_pseudo(uint16_t old_csum_net, uint32_t old_ph_sum, uint32_t new_ph_sum)
{
    uint16_t old_hc = (uint16_t)(~ntohs(old_csum_net) & 0xFFFFu);
    uint16_t old_ph_folded = (uint16_t)(~clatd_csum_fold(old_ph_sum) & 0xFFFFu);
    uint16_t new_ph_folded = (uint16_t)(~clatd_csum_fold(new_ph_sum) & 0xFFFFu);
    uint32_t acc = (uint32_t)old_hc + (uint32_t)(~old_ph_folded & 0xFFFFu) + (uint32_t)new_ph_folded;
    uint16_t res = clatd_csum_fold(acc);
    return htons(res);
}

void clatd_config_init_defaults(ClatConfig *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    (void)inet_pton(AF_INET, CLATD_DEFAULT_V4_STR, &cfg->local_v4);
    (void)inet_pton(AF_INET6, CLATD_DEFAULT_PFX_STR, &cfg->nat64_prefix96);
    cfg->mtu_v6 = 1440u;
}

int clatd_derive_clat_v6(const struct in6_addr *uplink_v6,
                         const struct in_addr *local_v4,
                         const struct in6_addr *nat64_prefix96,
                         uint32_t ifindex_hint,
                         struct in6_addr *out_clat_v6)
{
    if (!uplink_v6 || !local_v4 || !nat64_prefix96 || !out_clat_v6) {
        return -EINVAL;
    }
    /* Reject link-local fe80:: or loopback/unspecified */
    if (uplink_v6->s6_addr[0] == 0x00 ||
        (uplink_v6->s6_addr[0] == 0xfe && (uplink_v6->s6_addr[1] & 0xc0) == 0x80)) {
        return -EINVAL;
    }

    struct in6_addr c6;
    memset(&c6, 0, sizeof(c6));
    /* Copy /64 prefix from uplink global IPv6 address */
    memcpy(c6.s6_addr, uplink_v6->s6_addr, 8u);
    /* Interface identifier bytes 8..13: deterministic CLAT marker + local_v4 + ifindex */
    c6.s6_addr[8]  = 0x02u; /* Locally administered, u-bit = 0 */
    c6.s6_addr[9]  = 0xc1u;
    c6.s6_addr[10] = 0xa7u;
    c6.s6_addr[11] = (uint8_t)(ifindex_hint & 0xFFu);
    memcpy(&c6.s6_addr[12], local_v4, 4u);
    /* Ensure distinct from uplink_v6 itself */
    if (memcmp(&c6, uplink_v6, 16u) == 0) {
        c6.s6_addr[11] ^= 0x5Au;
    }

    /* Adjust bytes 14..15 for checksum neutrality wrt (local_v4 + nat64_prefix96):
     * sum16(c6) + sum16(nat64_prefix96[0..11]) == sum16(local_v4) (mod 0xFFFF) */
    c6.s6_addr[14] = 0u;
    c6.s6_addr[15] = 0u;
    uint32_t target = clatd_csum_partial(local_v4, 4u, 0u);
    uint32_t cur    = clatd_csum_partial(&c6, 14u, 0u);
    cur             = clatd_csum_partial(nat64_prefix96->s6_addr, 12u, cur);
    uint16_t cur_f  = (uint16_t)(~clatd_csum_fold(cur) & 0xFFFFu);
    uint16_t tgt_f  = (uint16_t)(~clatd_csum_fold(target) & 0xFFFFu);
    uint32_t adj32  = (uint32_t)tgt_f + (uint32_t)(~cur_f & 0xFFFFu);
    uint16_t adj16  = (uint16_t)(~clatd_csum_fold(adj32) & 0xFFFFu);
    if (adj16 == 0u) adj16 = 0xFFFFu;
    c6.s6_addr[14] = (uint8_t)((adj16 >> 8) & 0xFFu);
    c6.s6_addr[15] = (uint8_t)(adj16 & 0xFFu);
    if (memcmp(&c6, uplink_v6, 16u) == 0) {
        c6.s6_addr[11] ^= 0x01u;
        c6.s6_addr[14] = 0u;
        c6.s6_addr[15] = 0u;
        cur   = clatd_csum_partial(&c6, 14u, 0u);
        cur   = clatd_csum_partial(nat64_prefix96->s6_addr, 12u, cur);
        cur_f = (uint16_t)(~clatd_csum_fold(cur) & 0xFFFFu);
        adj32 = (uint32_t)tgt_f + (uint32_t)(~cur_f & 0xFFFFu);
        adj16 = (uint16_t)(~clatd_csum_fold(adj32) & 0xFFFFu);
        c6.s6_addr[14] = (uint8_t)((adj16 >> 8) & 0xFFu);
        c6.s6_addr[15] = (uint8_t)(adj16 & 0xFFu);
    }

    *out_clat_v6 = c6;
    return 0;
}

int clatd_extract_rfc7050_prefix96(const struct in6_addr *aaaa_record,
                                   struct in6_addr *out_prefix96)
{
    if (!aaaa_record || !out_prefix96) return -EINVAL;
    /* RFC 7050 ipv4only.arpa well-known IPv4 addresses: 192.0.0.170 (c0.00.00.aa) or .171 (.ab) */
    const uint8_t *b = aaaa_record->s6_addr;
    if (b[12] != 192u || b[13] != 0u || b[14] != 0u || (b[15] != 170u && b[15] != 171u)) {
        return -ENOENT;
    }
    memset(out_prefix96, 0, sizeof(*out_prefix96));
    memcpy(out_prefix96->s6_addr, b, 12u);
    return 0;
}

int clatd_build_dns64_aaaa_query(uint16_t txid, uint8_t *out_pkt, size_t cap)
{
    /* 12B DNS header + "\x08ipv4only\x04arpa\x00" (15B) + QTYPE(2B) + QCLASS(2B) = 31B */
    if (!out_pkt || cap < 32u) return -EINVAL;
    memset(out_pkt, 0, 31u);
    out_pkt[0] = (uint8_t)((txid >> 8) & 0xFFu);
    out_pkt[1] = (uint8_t)(txid & 0xFFu);
    out_pkt[2] = 0x01u; /* RD=1 */
    out_pkt[5] = 0x01u; /* QDCOUNT=1 */
    static const uint8_t k_qname[] = {
        8, 'i','p','v','4','o','n','l','y',
        4, 'a','r','p','a', 0,
        0, 28, /* QTYPE = AAAA */
        0, 1   /* QCLASS = IN */
    };
    memcpy(out_pkt + 12u, k_qname, sizeof(k_qname));
    return 12 + (int)sizeof(k_qname);
}

static int skip_dns_name(const uint8_t *pkt, size_t pkt_len, size_t off, size_t *out_next)
{
    size_t hops = 0u;
    while (off < pkt_len && hops++ < 64u) {
        uint8_t c = pkt[off];
        if (c == 0u) {
            *out_next = off + 1u;
            return 0;
        }
        if ((c & 0xC0u) == 0xC0u) {
            if (off + 1u >= pkt_len) return -EPROTO;
            *out_next = off + 2u;
            return 0;
        }
        if ((c & 0xC0u) != 0u) return -EPROTO;
        if (off + 1u + c > pkt_len) return -EPROTO;
        off += 1u + c;
    }
    return -EPROTO;
}

int clatd_parse_dns64_aaaa_reply(const uint8_t *pkt, size_t pkt_len,
                                 uint16_t expected_txid,
                                 struct in6_addr *out_prefix96)
{
    if (!pkt || pkt_len < 12u || !out_prefix96) return -EINVAL;
    uint16_t rx_id = (uint16_t)(((uint16_t)pkt[0] << 8) | pkt[1]);
    if (rx_id != expected_txid) return -EPROTO;
    if ((pkt[2] & 0x80u) == 0u || (pkt[3] & 0x0Fu) != 0u) return -ENOENT;
    uint16_t qd = (uint16_t)(((uint16_t)pkt[4] << 8) | pkt[5]);
    uint16_t an = (uint16_t)(((uint16_t)pkt[6] << 8) | pkt[7]);
    size_t off = 12u;
    for (uint16_t i = 0; i < qd; ++i) {
        if (skip_dns_name(pkt, pkt_len, off, &off) != 0) return -EPROTO;
        if (off + 4u > pkt_len) return -EPROTO;
        off += 4u;
    }
    for (uint16_t i = 0; i < an; ++i) {
        if (skip_dns_name(pkt, pkt_len, off, &off) != 0) return -EPROTO;
        if (off + 10u > pkt_len) return -EPROTO;
        uint16_t rtype  = (uint16_t)(((uint16_t)pkt[off] << 8) | pkt[off + 1u]);
        uint16_t rclass = (uint16_t)(((uint16_t)pkt[off + 2u] << 8) | pkt[off + 3u]);
        uint16_t rdlen  = (uint16_t)(((uint16_t)pkt[off + 8u] << 8) | pkt[off + 9u]);
        off += 10u;
        if (off + rdlen > pkt_len) return -EPROTO;
        if (rtype == 28u && rclass == 1u && rdlen == 16u) {
            struct in6_addr aaaa;
            memcpy(&aaaa, pkt + off, 16u);
            if (clatd_extract_rfc7050_prefix96(&aaaa, out_prefix96) == 0) {
                return 0;
            }
        }
        off += rdlen;
    }
    return -ENOENT;
}

static int translate_icmp_v4_to_v6(const ClatConfig *cfg,
                                   const uint8_t *icmp4, size_t icmp_len,
                                   const struct in6_addr *src6, const struct in6_addr *dst6,
                                   uint8_t *icmp6_out, size_t icmp6_cap)
{
    if (icmp_len < 8u || icmp_len > icmp6_cap) return -EINVAL;
    uint8_t type4 = icmp4[0];
    uint8_t code4 = icmp4[1];
    uint8_t type6 = 0u;
    uint8_t code6 = 0u;

    if (type4 == 8u && code4 == 0u) {
        /* Echo Request -> ICMPv6 Echo Request (128, 0) */
        type6 = 128u;
        code6 = 0u;
        memcpy(icmp6_out, icmp4, icmp_len);
        icmp6_out[0] = type6;
        icmp6_out[1] = code6;
        icmp6_out[2] = 0u;
        icmp6_out[3] = 0u;
        uint32_t sum = csum_pseudo_v6(src6, dst6, IPPROTO_ICMPV6, (uint32_t)icmp_len);
        sum = clatd_csum_partial(icmp6_out, icmp_len, sum);
        uint16_t cs = htons(clatd_csum_fold(sum));
        memcpy(icmp6_out + 2u, &cs, 2u);
        return (int)icmp_len;
    }
    if (type4 == 0u && code4 == 0u) {
        /* Echo Reply -> ICMPv6 Echo Reply (129, 0) */
        type6 = 129u;
        code6 = 0u;
        memcpy(icmp6_out, icmp4, icmp_len);
        icmp6_out[0] = type6;
        icmp6_out[1] = code6;
        icmp6_out[2] = 0u;
        icmp6_out[3] = 0u;
        uint32_t sum = csum_pseudo_v6(src6, dst6, IPPROTO_ICMPV6, (uint32_t)icmp_len);
        sum = clatd_csum_partial(icmp6_out, icmp_len, sum);
        uint16_t cs = htons(clatd_csum_fold(sum));
        memcpy(icmp6_out + 2u, &cs, 2u);
        return (int)icmp_len;
    }
    (void)cfg;
    return -EOPNOTSUPP;
}

int clatd_translate_v4_to_v6(const ClatConfig *cfg,
                             const uint8_t *v4_pkt, size_t v4_len,
                             uint8_t *v6_out, size_t v6_cap)
{
    if (!cfg || !v4_pkt || !v6_out || v4_len < CLATD_IPV4_MIN_HDR_LEN) {
        return -EINVAL;
    }
    uint8_t ver = (uint8_t)(v4_pkt[0] >> 4);
    uint8_t ihl = (uint8_t)((v4_pkt[0] & 0x0Fu) * 4u);
    if (ver != 4u || ihl < CLATD_IPV4_MIN_HDR_LEN || ihl > v4_len) {
        return -EINVAL;
    }
    uint16_t tot_len = (uint16_t)(((uint16_t)v4_pkt[2] << 8) | v4_pkt[3]);
    if (tot_len < ihl || tot_len > v4_len) {
        return -EINVAL;
    }
    uint8_t ttl = v4_pkt[8];
    if (ttl <= 1u) {
        return -ETIME;
    }
    uint8_t proto4 = v4_pkt[9];
    uint16_t frag_word = (uint16_t)(((uint16_t)v4_pkt[6] << 8) | v4_pkt[7]);
    bool more_frags = (frag_word & 0x2000u) != 0u;
    uint16_t frag_off8 = (uint16_t)(frag_word & 0x1FFFu);
    bool is_frag = more_frags || (frag_off8 != 0u);

    struct in_addr src4, dst4;
    memcpy(&src4, v4_pkt + 12u, 4u);
    memcpy(&dst4, v4_pkt + 16u, 4u);

    /* Reject multicast (224.0.0.0/4), broadcast, and loopback (127.0.0.0/8) destinations */
    uint8_t d0 = v4_pkt[16];
    if (d0 == 127u || d0 >= 224u || dst4.s_addr == 0u) {
        return -EADDRNOTAVAIL;
    }

    struct in6_addr src6 = cfg->clat_v6;
    struct in6_addr dst6 = cfg->nat64_prefix96;
    memcpy(&dst6.s6_addr[12], &dst4, 4u);

    const uint8_t *l4_in = v4_pkt + ihl;
    size_t l4_len = (size_t)tot_len - (size_t)ihl;
    size_t hdr6_total = CLATD_IPV6_HDR_LEN + (is_frag ? CLATD_IPV6_FRAG_LEN : 0u);
    if (hdr6_total + l4_len > v6_cap) {
        return -ENOSPC;
    }

    uint8_t nxt_hdr = (proto4 == IPPROTO_ICMP) ? IPPROTO_ICMPV6 : proto4;
    uint8_t *l4_out = v6_out + hdr6_total;

    if (!is_frag && proto4 == IPPROTO_ICMP) {
        int irc = translate_icmp_v4_to_v6(cfg, l4_in, l4_len, &src6, &dst6,
                                          l4_out, v6_cap - hdr6_total);
        if (irc < 0) return irc;
        l4_len = (size_t)irc;
    } else {
        if (l4_len > 0u) {
            memcpy(l4_out, l4_in, l4_len);
        }
        if (frag_off8 == 0u && proto4 == IPPROTO_TCP && l4_len >= 20u) {
            uint16_t old_cs;
            memcpy(&old_cs, l4_out + 16u, 2u);
            uint32_t ph4 = csum_pseudo_v4(&src4, &dst4, IPPROTO_TCP, (uint16_t)l4_len);
            uint32_t ph6 = csum_pseudo_v6(&src6, &dst6, IPPROTO_TCP, (uint32_t)l4_len);
            uint16_t new_cs = csum_update_pseudo(old_cs, ph4, ph6);
            memcpy(l4_out + 16u, &new_cs, 2u);
        } else if (frag_off8 == 0u && proto4 == IPPROTO_UDP && l4_len >= 8u) {
            uint16_t old_cs;
            memcpy(&old_cs, l4_out + 6u, 2u);
            uint16_t new_cs = 0u;
            if (old_cs == 0u) {
                /* RFC 7915 Section 4.5: IPv6 UDP checksum is mandatory even if IPv4 UDP had 0 */
                l4_out[6] = 0u;
                l4_out[7] = 0u;
                uint32_t sum = csum_pseudo_v6(&src6, &dst6, IPPROTO_UDP, (uint32_t)l4_len);
                sum = clatd_csum_partial(l4_out, l4_len, sum);
                uint16_t folded = clatd_csum_fold(sum);
                if (folded == 0u) folded = 0xFFFFu;
                new_cs = htons(folded);
            } else {
                uint32_t ph4 = csum_pseudo_v4(&src4, &dst4, IPPROTO_UDP, (uint16_t)l4_len);
                uint32_t ph6 = csum_pseudo_v6(&src6, &dst6, IPPROTO_UDP, (uint32_t)l4_len);
                new_cs = csum_update_pseudo(old_cs, ph4, ph6);
                if (new_cs == 0u) new_cs = 0xFFFFu;
            }
            memcpy(l4_out + 6u, &new_cs, 2u);
        }
    }

    size_t pay6_len = (is_frag ? CLATD_IPV6_FRAG_LEN : 0u) + l4_len;
    if (pay6_len > 65535u) return -EMSGSIZE;

    uint8_t tos = v4_pkt[1];
    v6_out[0] = (uint8_t)(0x60u | ((tos >> 4) & 0x0Fu));
    v6_out[1] = (uint8_t)((tos & 0x0Fu) << 4);
    v6_out[2] = 0u;
    v6_out[3] = 0u;
    v6_out[4] = (uint8_t)((pay6_len >> 8) & 0xFFu);
    v6_out[5] = (uint8_t)(pay6_len & 0xFFu);
    v6_out[6] = is_frag ? 44u : nxt_hdr;
    v6_out[7] = (uint8_t)(ttl - 1u);
    memcpy(v6_out + 8u,  &src6, 16u);
    memcpy(v6_out + 24u, &dst6, 16u);

    if (is_frag) {
        uint8_t *fh = v6_out + CLATD_IPV6_HDR_LEN;
        uint16_t foff_flags = (uint16_t)((frag_off8 << 3) | (more_frags ? 1u : 0u));
        fh[0] = nxt_hdr;
        fh[1] = 0u;
        fh[2] = (uint8_t)((foff_flags >> 8) & 0xFFu);
        fh[3] = (uint8_t)(foff_flags & 0xFFu);
        fh[4] = 0u;
        fh[5] = 0u;
        fh[6] = v4_pkt[4]; /* IPv4 Identification */
        fh[7] = v4_pkt[5];
    }

    return (int)(CLATD_IPV6_HDR_LEN + pay6_len);
}

static int translate_icmp_v6_to_v4(const ClatConfig *cfg,
                                   const uint8_t *icmp6, size_t icmp_len,
                                   uint8_t *icmp4_out, size_t icmp4_cap)
{
    if (icmp_len < 8u || icmp4_cap < 8u) return -EINVAL;
    uint8_t type6 = icmp6[0];
    uint8_t code6 = icmp6[1];

    if ((type6 == 128u || type6 == 129u) && code6 == 0u) {
        if (icmp_len > icmp4_cap) return -ENOSPC;
        memcpy(icmp4_out, icmp6, icmp_len);
        icmp4_out[0] = (type6 == 128u) ? 8u : 0u;
        icmp4_out[1] = 0u;
        icmp4_out[2] = 0u;
        icmp4_out[3] = 0u;
        uint16_t cs = clatd_ipv4_header_csum(icmp4_out, icmp_len);
        memcpy(icmp4_out + 2u, &cs, 2u);
        return (int)icmp_len;
    }

    /* ICMPv6 Error messages (1=Dest Unreach, 2=Packet Too Big, 3=Time Exceeded) carry inner IPv6 */
    if (type6 == 1u || type6 == 2u || type6 == 3u) {
        uint8_t type4 = 3u;
        uint8_t code4 = 1u;
        uint16_t mtu4 = 0u;
        if (type6 == 2u) {
            /* Packet Too Big -> Fragmentation Needed (Type 3, Code 4) with MTU - 20 (RFC 7915) */
            type4 = 3u;
            code4 = 4u;
            uint32_t mtu6 = ((uint32_t)icmp6[4] << 24) | ((uint32_t)icmp6[5] << 16) |
                            ((uint32_t)icmp6[6] << 8)  | (uint32_t)icmp6[7];
            if (mtu6 >= 1280u && mtu6 <= 65535u) {
                mtu4 = (uint16_t)(mtu6 - 20u);
            } else {
                mtu4 = 1260u;
            }
        } else if (type6 == 3u) {
            type4 = 11u;
            code4 = code6;
        } else {
            type4 = 3u;
            code4 = (code6 == 4u) ? 3u : 1u;
        }

        const uint8_t *inner6 = icmp6 + 8u;
        size_t inner6_len = icmp_len - 8u;
        if (inner6_len < CLATD_IPV6_HDR_LEN || 8u + CLATD_IPV4_MIN_HDR_LEN > icmp4_cap) {
            return -EINVAL;
        }
        /* Translate inner IPv6 header back to inner IPv4 (flipping src/dst expectation: inner was sent v4->v6!) */
        if ((inner6[0] >> 4) != 6u) return -EINVAL;
        if (memcmp(inner6 + 8u, &cfg->clat_v6, 16u) != 0 ||
            memcmp(inner6 + 24u, cfg->nat64_prefix96.s6_addr, 12u) != 0) {
            return -EADDRNOTAVAIL;
        }
        size_t copy_tail = inner6_len - CLATD_IPV6_HDR_LEN;
        if (copy_tail > 64u) copy_tail = 64u;
        if (8u + CLATD_IPV4_MIN_HDR_LEN + copy_tail > icmp4_cap) {
            copy_tail = icmp4_cap - 8u - CLATD_IPV4_MIN_HDR_LEN;
        }

        memset(icmp4_out, 0, 8u);
        icmp4_out[0] = type4;
        icmp4_out[1] = code4;
        icmp4_out[6] = (uint8_t)((mtu4 >> 8) & 0xFFu);
        icmp4_out[7] = (uint8_t)(mtu4 & 0xFFu);

        uint8_t *in4 = icmp4_out + 8u;
        uint16_t in_tot = (uint16_t)(CLATD_IPV4_MIN_HDR_LEN + copy_tail);
        in4[0] = 0x45u;
        in4[1] = 0u;
        in4[2] = (uint8_t)((in_tot >> 8) & 0xFFu);
        in4[3] = (uint8_t)(in_tot & 0xFFu);
        in4[4] = 0u;
        in4[5] = 0u;
        in4[6] = 0x40u;
        in4[7] = 0u;
        in4[8] = inner6[7];
        in4[9] = (inner6[6] == IPPROTO_ICMPV6) ? IPPROTO_ICMP : inner6[6];
        in4[10] = 0u;
        in4[11] = 0u;
        memcpy(in4 + 12u, &cfg->local_v4, 4u);
        memcpy(in4 + 16u, inner6 + 36u, 4u);
        uint16_t ihcs = clatd_ipv4_header_csum(in4, CLATD_IPV4_MIN_HDR_LEN);
        memcpy(in4 + 10u, &ihcs, 2u);
        if (copy_tail > 0u) {
            memcpy(in4 + CLATD_IPV4_MIN_HDR_LEN, inner6 + CLATD_IPV6_HDR_LEN, copy_tail);
        }

        size_t out_len = 8u + CLATD_IPV4_MIN_HDR_LEN + copy_tail;
        uint16_t cs = clatd_ipv4_header_csum(icmp4_out, out_len);
        memcpy(icmp4_out + 2u, &cs, 2u);
        return (int)out_len;
    }
    return -EOPNOTSUPP;
}

int clatd_translate_v6_to_v4(const ClatConfig *cfg,
                             const uint8_t *v6_pkt, size_t v6_len,
                             uint8_t *v4_out, size_t v4_cap)
{
    if (!cfg || !v6_pkt || !v4_out || v6_len < CLATD_IPV6_HDR_LEN) {
        return -EINVAL;
    }
    if ((v6_pkt[0] >> 4) != 6u) {
        return -EINVAL;
    }
    uint16_t pay6_len = (uint16_t)(((uint16_t)v6_pkt[4] << 8) | v6_pkt[5]);
    if ((size_t)CLATD_IPV6_HDR_LEN + (size_t)pay6_len > v6_len) {
        return -EINVAL;
    }
    uint8_t hop = v6_pkt[7];
    if (hop <= 1u) {
        return -ETIME;
    }

    struct in6_addr src6, dst6;
    memcpy(&src6, v6_pkt + 8u,  16u);
    memcpy(&dst6, v6_pkt + 24u, 16u);

    /* Must originate from NAT64 /96 prefix and target our CLAT /128 address */
    if (memcmp(&dst6, &cfg->clat_v6, 16u) != 0 ||
        memcmp(src6.s6_addr, cfg->nat64_prefix96.s6_addr, 12u) != 0) {
        return -EADDRNOTAVAIL;
    }

    struct in_addr src4, dst4;
    memcpy(&src4, &src6.s6_addr[12], 4u);
    dst4 = cfg->local_v4;

    uint8_t nxt = v6_pkt[6];
    size_t ext_off = CLATD_IPV6_HDR_LEN;
    uint16_t ip4_id = 0u;
    uint16_t ip4_frag_word = 0x4000u; /* DF=1 by default */
    uint16_t frag_off8 = 0u;

    if (nxt == 44u) {
        /* IPv6 Fragment Header */
        if (pay6_len < CLATD_IPV6_FRAG_LEN) return -EINVAL;
        const uint8_t *fh = v6_pkt + ext_off;
        nxt = fh[0];
        uint16_t foff_m = (uint16_t)(((uint16_t)fh[2] << 8) | fh[3]);
        frag_off8 = (uint16_t)((foff_m >> 3) & 0x1FFFu);
        bool mf = (foff_m & 0x0001u) != 0u;
        ip4_frag_word = (uint16_t)((mf ? 0x2000u : 0u) | frag_off8);
        ip4_id = (uint16_t)(((uint16_t)fh[6] << 8) | fh[7]);
        ext_off += CLATD_IPV6_FRAG_LEN;
    }

    size_t l4_len = (size_t)CLATD_IPV6_HDR_LEN + (size_t)pay6_len - ext_off;
    const uint8_t *l4_in = v6_pkt + ext_off;
    if (CLATD_IPV4_MIN_HDR_LEN + l4_len > v4_cap || CLATD_IPV4_MIN_HDR_LEN + l4_len > 65535u) {
        return -ENOSPC;
    }

    uint8_t proto4 = (nxt == IPPROTO_ICMPV6) ? IPPROTO_ICMP : nxt;
    uint8_t *l4_out = v4_out + CLATD_IPV4_MIN_HDR_LEN;

    if (frag_off8 == 0u && nxt == IPPROTO_ICMPV6) {
        int irc = translate_icmp_v6_to_v4(cfg, l4_in, l4_len, l4_out, v4_cap - CLATD_IPV4_MIN_HDR_LEN);
        if (irc < 0) return irc;
        l4_len = (size_t)irc;
    } else {
        if (l4_len > 0u) {
            memcpy(l4_out, l4_in, l4_len);
        }
        if (frag_off8 == 0u && nxt == IPPROTO_TCP && l4_len >= 20u) {
            uint16_t old_cs;
            memcpy(&old_cs, l4_out + 16u, 2u);
            uint32_t ph6 = csum_pseudo_v6(&src6, &dst6, IPPROTO_TCP, (uint32_t)l4_len);
            uint32_t ph4 = csum_pseudo_v4(&src4, &dst4, IPPROTO_TCP, (uint16_t)l4_len);
            uint16_t new_cs = csum_update_pseudo(old_cs, ph6, ph4);
            memcpy(l4_out + 16u, &new_cs, 2u);
        } else if (frag_off8 == 0u && nxt == IPPROTO_UDP && l4_len >= 8u) {
            uint16_t old_cs;
            memcpy(&old_cs, l4_out + 6u, 2u);
            if (old_cs != 0u) {
                uint32_t ph6 = csum_pseudo_v6(&src6, &dst6, IPPROTO_UDP, (uint32_t)l4_len);
                uint32_t ph4 = csum_pseudo_v4(&src4, &dst4, IPPROTO_UDP, (uint16_t)l4_len);
                uint16_t new_cs = csum_update_pseudo(old_cs, ph6, ph4);
                if (new_cs == 0u) new_cs = 0xFFFFu;
                memcpy(l4_out + 6u, &new_cs, 2u);
            }
        }
    }

    uint16_t tot4 = (uint16_t)(CLATD_IPV4_MIN_HDR_LEN + l4_len);
    uint8_t tclass = (uint8_t)(((v6_pkt[0] & 0x0Fu) << 4) | ((v6_pkt[1] >> 4) & 0x0Fu));
    v4_out[0]  = 0x45u;
    v4_out[1]  = tclass;
    v4_out[2]  = (uint8_t)((tot4 >> 8) & 0xFFu);
    v4_out[3]  = (uint8_t)(tot4 & 0xFFu);
    v4_out[4]  = (uint8_t)((ip4_id >> 8) & 0xFFu);
    v4_out[5]  = (uint8_t)(ip4_id & 0xFFu);
    v4_out[6]  = (uint8_t)((ip4_frag_word >> 8) & 0xFFu);
    v4_out[7]  = (uint8_t)(ip4_frag_word & 0xFFu);
    v4_out[8]  = (uint8_t)(hop - 1u);
    v4_out[9]  = proto4;
    v4_out[10] = 0u;
    v4_out[11] = 0u;
    memcpy(v4_out + 12u, &src4, 4u);
    memcpy(v4_out + 16u, &dst4, 4u);
    uint16_t hcs = clatd_ipv4_header_csum(v4_out, CLATD_IPV4_MIN_HDR_LEN);
    memcpy(v4_out + 10u, &hcs, 2u);

    return (int)tot4;
}
