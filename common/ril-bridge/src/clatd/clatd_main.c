/* SPDX-License-Identifier: Apache-2.0
 * clatd_main.c - Wave 4.9B Track 5 Lightweight 464XLAT Daemon for Pure-IPv6 5G SA Bearers
 *
 * Usage:
 *   clatd -i <uplink_ifname> [-t <tun_ifname>] [-4 <local_v4>] [-p <nat64_prefix96>] [-d <dns64_v6>]
 *
 * Sets /proc/sys/net/ipv6/conf/<uplink>/proxy_ndp=1, discovers RFC 7050 NAT64 prefix via
 * carrier DNS64 (falling back to 64:ff9b::/96), adds checksum-neutral /128 CLAT IPv6 address +
 * NDP proxy entry, opens /dev/net/tun (v4-wwan*), configures 192.0.0.4/29 + IPv4 default route,
 * and translates IPv4 <-> IPv6 packets statelessly per RFC 7915.
 */
#define _GNU_SOURCE
#include "clatd_core.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void write_sysctl_str(const char *path, const char *val)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t wr = write(fd, val, strlen(val));
        (void)wr;
        close(fd);
    }
}

static int find_uplink_global_v6(const char *ifname, struct in6_addr *out_v6)
{
    int fd = open("/proc/net/if_inet6", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[8192];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';

    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr)) {
        char hex32[40] = {0}, dev[32] = {0};
        unsigned int idx = 0, plen = 0, scope = 0, flags = 0;
        if (sscanf(line, "%32s %x %x %x %x %31s", hex32, &idx, &plen, &scope, &flags, dev) == 6) {
            if (strcmp(dev, ifname) != 0 || scope != 0x00u || (flags & 0x80u) != 0u) continue;
            if (strlen(hex32) != 32u) continue;
            struct in6_addr cand;
            int ok = 1;
            for (int i = 0; i < 16; ++i) {
                char b2[3] = { hex32[i * 2], hex32[i * 2 + 1], '\0' };
                char *end = NULL;
                unsigned long v = strtoul(b2, &end, 16);
                if (!end || *end != '\0') { ok = 0; break; }
                cand.s6_addr[i] = (uint8_t)v;
            }
            if (ok && cand.s6_addr[0] != 0xfe && cand.s6_addr[0] != 0x00) {
                *out_v6 = cand;
                return 0;
            }
        }
    }
    return -ENOENT;
}

static int query_dns64_prefix_udp(const char *dns64_ip, const char *uplink_if, struct in6_addr *out_pfx)
{
    if (!dns64_ip || !dns64_ip[0] || !out_pfx) return -1;
    struct sockaddr_in6 dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    dst.sin6_port = htons(53);
    if (inet_pton(AF_INET6, dns64_ip, &dst.sin6_addr) != 1) return -1;

    int s = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    if (uplink_if && uplink_if[0]) {
        (void)setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, uplink_if, (socklen_t)(strlen(uplink_if) + 1u));
    }

    uint8_t qpkt[64];
    uint16_t txid = (uint16_t)((getpid() ^ time(NULL)) & 0xFFFFu);
    int qlen = clatd_build_dns64_aaaa_query(txid, qpkt, sizeof(qpkt));
    if (qlen <= 0 || sendto(s, qpkt, (size_t)qlen, 0, (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
        close(s);
        return -1;
    }

    struct pollfd pfd = { .fd = s, .events = POLLIN, .revents = 0 };
    int rc = -ETIMEDOUT;
    if (poll(&pfd, 1, 1200) > 0 && (pfd.revents & POLLIN) != 0) {
        uint8_t rpkt[512];
        ssize_t rn = recv(s, rpkt, sizeof(rpkt), 0);
        if (rn > 12) {
            rc = clatd_parse_dns64_aaaa_reply(rpkt, (size_t)rn, txid, out_pfx);
        }
    }
    close(s);
    return rc;
}

static int netlink_add_clat_addr_and_route(uint32_t uplink_idx, const struct in6_addr *clat_v6,
                                           uint32_t tun_idx, bool add_mode)
{
    int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (nl < 0) return -errno;

    /* 1. Add/Del /128 CLAT IPv6 address (IFA_F_NODAD = 0x02) on uplink_idx so kernel answers Neighbor Solicitation */
    struct {
        struct nlmsghdr  nh;
        struct ifaddrmsg ifa;
        uint8_t          attrs[64];
    } req;
    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len   = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
    req.nh.nlmsg_type  = add_mode ? RTM_NEWADDR : RTM_DELADDR;
    req.nh.nlmsg_flags = NLM_F_REQUEST | (add_mode ? (NLM_F_CREATE | NLM_F_REPLACE) : 0);
    req.nh.nlmsg_seq   = 1u;
    req.ifa.ifa_family = AF_INET6;
    req.ifa.ifa_prefixlen = 128u;
    req.ifa.ifa_flags  = 0x02u; /* IFA_F_NODAD */
    req.ifa.ifa_index  = uplink_idx;

    struct rtattr *rta = (struct rtattr *)(((uint8_t *)&req) + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = IFA_LOCAL;
    rta->rta_len  = RTA_LENGTH(16);
    memcpy(RTA_DATA(rta), clat_v6, 16u);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

    rta = (struct rtattr *)(((uint8_t *)&req) + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = IFA_ADDRESS;
    rta->rta_len  = RTA_LENGTH(16);
    memcpy(RTA_DATA(rta), clat_v6, 16u);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);
    (void)send(nl, &req, req.nh.nlmsg_len, 0);

    /* 2. Add/Del IPv4 default route (0.0.0.0/0 dev v4-wwan* metric 250) in main table */
    if (tun_idx > 0u) {
        struct {
            struct nlmsghdr nh;
            struct rtmsg    rt;
            uint8_t         attrs[64];
        } rreq;
        memset(&rreq, 0, sizeof(rreq));
        rreq.nh.nlmsg_len   = NLMSG_LENGTH(sizeof(struct rtmsg));
        rreq.nh.nlmsg_type  = add_mode ? RTM_NEWROUTE : RTM_DELROUTE;
        rreq.nh.nlmsg_flags = NLM_F_REQUEST | (add_mode ? (NLM_F_CREATE | NLM_F_APPEND) : 0);
        rreq.nh.nlmsg_seq   = 2u;
        rreq.rt.rtm_family   = AF_INET;
        rreq.rt.rtm_table    = RT_TABLE_MAIN;
        rreq.rt.rtm_protocol = RTPROT_BOOT;
        rreq.rt.rtm_scope    = RT_SCOPE_LINK;
        rreq.rt.rtm_type     = RTN_UNICAST;

        struct rtattr *rr = (struct rtattr *)(((uint8_t *)&rreq) + NLMSG_ALIGN(rreq.nh.nlmsg_len));
        rr->rta_type = RTA_OIF;
        rr->rta_len  = RTA_LENGTH(4);
        memcpy(RTA_DATA(rr), &tun_idx, 4u);
        rreq.nh.nlmsg_len = NLMSG_ALIGN(rreq.nh.nlmsg_len) + RTA_ALIGN(rr->rta_len);

        uint32_t prio = 250u;
        rr = (struct rtattr *)(((uint8_t *)&rreq) + NLMSG_ALIGN(rreq.nh.nlmsg_len));
        rr->rta_type = RTA_PRIORITY;
        rr->rta_len  = RTA_LENGTH(4);
        memcpy(RTA_DATA(rr), &prio, 4u);
        rreq.nh.nlmsg_len = NLMSG_ALIGN(rreq.nh.nlmsg_len) + RTA_ALIGN(rr->rta_len);
        (void)send(nl, &rreq, rreq.nh.nlmsg_len, 0);
    }

    close(nl);
    return 0;
}

static int open_and_configure_tun(const char *tun_name, const struct in_addr *v4_addr, uint16_t mtu4)
{
    int tfd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (tfd < 0) return -errno;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", tun_name);
    if (ioctl(tfd, TUNSETIFF, &ifr) != 0) {
        int err = -errno;
        close(tfd);
        return err;
    }

    int ctl = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (ctl >= 0) {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr = *v4_addr;
        memcpy(&ifr.ifr_addr, &sin, sizeof(sin));
        (void)ioctl(ctl, SIOCSIFADDR, &ifr);

        (void)inet_pton(AF_INET, "255.255.255.248", &sin.sin_addr);
        memcpy(&ifr.ifr_netmask, &sin, sizeof(sin));
        (void)ioctl(ctl, SIOCSIFNETMASK, &ifr);

        ifr.ifr_mtu = (int)mtu4;
        (void)ioctl(ctl, SIOCSIFMTU, &ifr);

        if (ioctl(ctl, SIOCGIFFLAGS, &ifr) == 0) {
            ifr.ifr_flags |= (short)(IFF_UP | IFF_RUNNING);
            (void)ioctl(ctl, SIOCSIFFLAGS, &ifr);
        }
        close(ctl);
    }
    return tfd;
}

int main(int argc, char **argv)
{
    const char *uplink_if = NULL;
    char tun_if[IFNAMSIZ] = {0};
    const char *v4_str = CLATD_DEFAULT_V4_STR;
    const char *pfx_str = NULL;
    const char *dns64_str = NULL;
    const char *uplink_v6_str = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("clatd %s\n", CLATD_BUILD_TAG);
            return 0;
        } else if ((strcmp(argv[i], "-i") == 0 || strcmp(argv[i], "--uplink") == 0) && i + 1 < argc) {
            uplink_if = argv[++i];
        } else if ((strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--tun") == 0) && i + 1 < argc) {
            snprintf(tun_if, sizeof(tun_if), "%s", argv[++i]);
        } else if ((strcmp(argv[i], "-4") == 0 || strcmp(argv[i], "--v4-addr") == 0) && i + 1 < argc) {
            v4_str = argv[++i];
        } else if ((strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--prefix") == 0) && i + 1 < argc) {
            pfx_str = argv[++i];
        } else if ((strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--dns64") == 0) && i + 1 < argc) {
            dns64_str = argv[++i];
        } else if (strcmp(argv[i], "--uplink-v6") == 0 && i + 1 < argc) {
            uplink_v6_str = argv[++i];
        }
    }

    if (!uplink_if || !uplink_if[0]) {
        fprintf(stderr, "Usage: %s -i <uplink_ifname> [-t v4-wwanX] [-4 192.0.0.4] [-p 64:ff9b::] [-d <dns64_v6>]\n", argv[0]);
        return 2;
    }
    if (!tun_if[0]) {
        snprintf(tun_if, sizeof(tun_if), "v4-%s", uplink_if);
    }

    uint32_t uplink_idx = if_nametoindex(uplink_if);
    if (uplink_idx == 0u) {
        fprintf(stderr, "clatd: uplink %s not found\n", uplink_if);
        return 1;
    }

    ClatConfig cfg;
    clatd_config_init_defaults(&cfg);
    (void)inet_pton(AF_INET, v4_str, &cfg.local_v4);
    if (pfx_str && pfx_str[0]) {
        char clean_pfx[64];
        snprintf(clean_pfx, sizeof(clean_pfx), "%s", pfx_str);
        char *slash = strchr(clean_pfx, '/');
        if (slash) *slash = '\0';
        (void)inet_pton(AF_INET6, clean_pfx, &cfg.nat64_prefix96);
    } else if (dns64_str && dns64_str[0]) {
        (void)query_dns64_prefix_udp(dns64_str, uplink_if, &cfg.nat64_prefix96);
    }

    struct in6_addr uplink_v6;
    memset(&uplink_v6, 0, sizeof(uplink_v6));
    if (uplink_v6_str && inet_pton(AF_INET6, uplink_v6_str, &uplink_v6) == 1) {
        /* explicit */
    } else if (find_uplink_global_v6(uplink_if, &uplink_v6) != 0) {
        fprintf(stderr, "clatd: no global IPv6 address on %s\n", uplink_if);
        return 1;
    }

    if (clatd_derive_clat_v6(&uplink_v6, &cfg.local_v4, &cfg.nat64_prefix96, uplink_idx, &cfg.clat_v6) != 0) {
        fprintf(stderr, "clatd: failed to derive CLAT /128 IPv6\n");
        return 1;
    }

    char sys_ndp[128];
    snprintf(sys_ndp, sizeof(sys_ndp), "/proc/sys/net/ipv6/conf/%s/proxy_ndp", uplink_if);
    write_sysctl_str(sys_ndp, "1\n");
    write_sysctl_str("/proc/sys/net/ipv6/conf/all/proxy_ndp", "1\n");
    write_sysctl_str("/proc/sys/net/ipv4/ip_forward", "1\n");

    int tun_fd = open_and_configure_tun(tun_if, &cfg.local_v4, 1400u);
    if (tun_fd < 0) {
        fprintf(stderr, "clatd: failed to open TUN %s: %d\n", tun_if, tun_fd);
        return 1;
    }
    uint32_t tun_idx = if_nametoindex(tun_if);
    (void)netlink_add_clat_addr_and_route(uplink_idx, &cfg.clat_v6, tun_idx, true);

    /* Raw AF_INET6 socket for transmitting translated IPv6 packets + AF_PACKET ETH_P_IPV6 for receiving */
    int tx6_fd = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_RAW);
    int rx6_fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_IPV6));
    if (tx6_fd < 0 || rx6_fd < 0) {
        if (tx6_fd >= 0) close(tx6_fd);
        if (rx6_fd >= 0) close(rx6_fd);
        (void)netlink_add_clat_addr_and_route(uplink_idx, &cfg.clat_v6, tun_idx, false);
        close(tun_fd);
        return 1;
    }
    int hdrincl = 1;
    (void)setsockopt(tx6_fd, IPPROTO_IPV6, IPV6_HDRINCL, &hdrincl, sizeof(hdrincl));
    (void)setsockopt(tx6_fd, SOL_SOCKET, SO_BINDTODEVICE, uplink_if, (socklen_t)(strlen(uplink_if) + 1u));

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_IPV6);
    sll.sll_ifindex  = (int)uplink_idx;
    (void)bind(rx6_fd, (const struct sockaddr *)&sll, sizeof(sll));

    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    signal(SIGPIPE, SIG_IGN);

    uint8_t in_buf[4096], out_buf[4096];
    while (!g_stop) {
        struct pollfd pfds[2] = {
            { .fd = tun_fd, .events = POLLIN, .revents = 0 },
            { .fd = rx6_fd, .events = POLLIN, .revents = 0 },
        };
        int prc = poll(pfds, 2, 2000);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) {
            if (if_nametoindex(uplink_if) == 0u) break;
            continue;
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            ssize_t nr = read(tun_fd, in_buf, sizeof(in_buf));
            if (nr > 0) {
                int v6len = clatd_translate_v4_to_v6(&cfg, in_buf, (size_t)nr, out_buf, sizeof(out_buf));
                if (v6len >= (int)CLATD_IPV6_HDR_LEN) {
                    struct sockaddr_in6 d6;
                    memset(&d6, 0, sizeof(d6));
                    d6.sin6_family = AF_INET6;
                    memcpy(&d6.sin6_addr, out_buf + 24u, 16u);
                    (void)sendto(tx6_fd, out_buf, (size_t)v6len, 0, (const struct sockaddr *)&d6, sizeof(d6));
                }
            }
        }
        if ((pfds[1].revents & POLLIN) != 0) {
            ssize_t nr = recv(rx6_fd, in_buf, sizeof(in_buf), 0);
            if (nr >= (ssize_t)CLATD_IPV6_HDR_LEN) {
                int v4len = clatd_translate_v6_to_v4(&cfg, in_buf, (size_t)nr, out_buf, sizeof(out_buf));
                if (v4len >= (int)CLATD_IPV4_MIN_HDR_LEN) {
                    ssize_t wr = write(tun_fd, out_buf, (size_t)v4len);
                    (void)wr;
                }
            }
        }
    }

    (void)netlink_add_clat_addr_and_route(uplink_idx, &cfg.clat_v6, tun_idx, false);
    close(rx6_fd);
    close(tx6_fd);
    close(tun_fd);
    return 0;
}
