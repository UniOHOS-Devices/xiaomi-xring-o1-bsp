/* SPDX-License-Identifier: Apache-2.0
 * clatd_core.h - Wave 4.9B Track 5 Stateless 464XLAT (RFC 6877 / RFC 7915 / RFC 7050) Core Engine
 *
 * Pure C11 bounds-checked IPv4 <-> IPv6 stateless packet translator & NAT64 prefix resolver
 * for pure-IPv6 5G SA cellular bearers (e.g. wwan0 / wwan1 -> v4-wwan0 / v4-wwan1) and
 * personal hotspot / USB tethering IPv4 compatibility.
 *
 * ZERO fchmod(), ZERO abort(), ZERO emutls, 100% deterministic host ASan/UBSan/TSan testable.
 */
#ifndef DIJUN_CLATD_CORE_H
#define DIJUN_CLATD_CORE_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CLATD_BUILD_TAG        "w49b-t5-clatd-464xlat-20261129"
#define CLATD_DEFAULT_V4_STR   "192.0.0.4"
#define CLATD_DEFAULT_PFX_STR  "64:ff9b::"
#define CLATD_IPV6_HDR_LEN     40U
#define CLATD_IPV6_FRAG_LEN    8U
#define CLATD_IPV4_MIN_HDR_LEN 20U
#define CLATD_MAX_PACKET_LEN   65535U

typedef struct {
    struct in_addr  local_v4;       /* Default 192.0.0.4 (RFC 7335) */
    struct in6_addr clat_v6;        /* Dedicated /128 in uplink /64 subnet */
    struct in6_addr nat64_prefix96; /* Default 64:ff9b::/96 or RFC 7050 discovered /96 */
    uint16_t        mtu_v6;         /* Default 1420..1500 */
} ClatConfig;

/* RFC 1071 16-bit one's complement checksum helpers */
uint32_t clatd_csum_partial(const void *buf, size_t len, uint32_t sum);
uint16_t clatd_csum_fold(uint32_t sum);
uint16_t clatd_ipv4_header_csum(const void *iphdr, size_t ihl_bytes);

/* Derive a deterministic checksum-friendly /128 CLAT IPv6 address inside uplink_v6's /64 subnet */
int clatd_derive_clat_v6(const struct in6_addr *uplink_v6,
                         const struct in_addr *local_v4,
                         const struct in6_addr *nat64_prefix96,
                         uint32_t ifindex_hint,
                         struct in6_addr *out_clat_v6);

/* Validate and extract /96 NAT64 prefix from an ipv4only.arpa AAAA response address
 * (RFC 7050: ends with 192.0.0.170 = c0:00:00:aa or 192.0.0.171 = c0:00:00:ab) */
int clatd_extract_rfc7050_prefix96(const struct in6_addr *aaaa_record,
                                   struct in6_addr *out_prefix96);

/* Parse raw DNS AAAA response packet for ipv4only.arpa and extract /96 NAT64 prefix */
int clatd_parse_dns64_aaaa_reply(const uint8_t *pkt, size_t pkt_len,
                                 uint16_t expected_txid,
                                 struct in6_addr *out_prefix96);

/* Build minimal DNS query packet for "ipv4only.arpa" QTYPE=AAAA (28), QCLASS=IN (1) */
int clatd_build_dns64_aaaa_query(uint16_t txid, uint8_t *out_pkt, size_t cap);

/* RFC 7915 Stateless IPv4 -> IPv6 translation:
 * Translates an IPv4 packet from TUN (v4-wwan*) into an IPv6 packet ready for uplink wwan*.
 * Returns translated IPv6 packet byte length (>0) on success, or negative errno on drop/invalid. */
int clatd_translate_v4_to_v6(const ClatConfig *cfg,
                             const uint8_t *v4_pkt, size_t v4_len,
                             uint8_t *v6_out, size_t v6_cap);

/* RFC 7915 Stateless IPv6 -> IPv4 translation:
 * Translates an IPv6 packet destined to cfg->clat_v6 from NAT64 prefix96 into an IPv4 packet.
 * Returns translated IPv4 packet byte length (>0) on success, or negative errno on drop/non-CLAT. */
int clatd_translate_v6_to_v4(const ClatConfig *cfg,
                             const uint8_t *v6_pkt, size_t v6_len,
                             uint8_t *v4_out, size_t v4_cap);

/* Initialize default ClatConfig (192.0.0.4 + 64:ff9b::/96) */
void clatd_config_init_defaults(ClatConfig *cfg);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_CLATD_CORE_H */
