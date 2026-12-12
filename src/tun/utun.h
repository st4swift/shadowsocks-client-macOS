#ifndef SS2022_TUN_UTUN_H
#define SS2022_TUN_UTUN_H

#include "net/outbound.h"
#include "tun/fakedns.h"

typedef struct ss_utun ss_utun_t;

/* Opens kernel macOS utunN interface (requires root), configures 198.18.0.1/15, split default routes,
   remote SS server host route bypass, IP_BOUND_IF on app->phys_ifindex, and sets system DNS to 198.18.0.1. */
ss_utun_t *ss_utun_start(ss_app_ctx_t *app, ss_fakedns_t *fakedns, char *err, size_t err_len);

/* Attaches the exact same userspace utun packet stack ([4B AF_INET BE] + IPv4 TCP/UDP/DNS packet)
   to an existing datagram socketpair fd for rootless automated unit & integration testing! */
ss_utun_t *ss_utun_attach_fd(ss_app_ctx_t *app, ss_fakedns_t *fakedns, int packet_fd);

const char *ss_utun_ifname(const ss_utun_t *tun);
void ss_utun_refresh_server_bypass(ss_utun_t *tun);
void ss_utun_stop(ss_utun_t *tun);

/* Exposed RFC 1071 IPv4 + TCP/UDP checksum utilities for unit testing */
uint16_t ss_ipv4_checksum(const void *data, size_t len);
uint16_t ss_l4_ipv4_checksum(uint32_t src_ip_nbo,
                             uint32_t dst_ip_nbo,
                             uint8_t proto,
                             const void *l4_data,
                             size_t l4_len);

#endif /* SS2022_TUN_UTUN_H */
