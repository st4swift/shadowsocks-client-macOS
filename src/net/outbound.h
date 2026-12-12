#ifndef SS2022_OUTBOUND_H
#define SS2022_OUTBOUND_H

#include "event/loop.h"
#include "protocol/ss2022_tcp.h"
#include "protocol/ss2022_udp.h"
#include "router/router.h"

/* Optional Fake-IP reverse lookup hook registered by TUN/FakeDNS engine */
typedef bool (*ss_fakeip_lookup_fn)(struct in_addr fake_ip, char *out_domain, size_t out_cap, void *ctx);

typedef struct {
    ss_loop_t *loop;
    ss_config_t *cfg;
    ss_router_t *router;
    unsigned int phys_ifindex; /* >0 when TUN mode is active so outbound sockets set IP_BOUND_IF / IPV6_BOUND_IF */

    ss_fakeip_lookup_fn fakeip_lookup;
    ss_fakeip_lookup_fn real_ip_lookup;
    void *fakeip_ctx;

    void (*on_network_reset)(void *ctx);
    void *on_network_reset_ctx;

    void (*on_route_error)(void *ctx);
    void *on_route_error_ctx;

    uint64_t active_tcp_tunnels;
    uint64_t total_tcp_connections;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
} ss_app_ctx_t;

typedef struct ss_upstream_tcp ss_upstream_tcp_t;
typedef struct ss_upstream_udp ss_upstream_udp_t;

typedef void (*ss_upstream_tcp_data_cb)(ss_upstream_tcp_t *up, const uint8_t *data, size_t len, void *arg);
typedef void (*ss_upstream_tcp_writable_cb)(ss_upstream_tcp_t *up, void *arg);
typedef void (*ss_upstream_tcp_close_cb)(ss_upstream_tcp_t *up, void *arg);

typedef void (*ss_upstream_udp_pkt_cb)(ss_upstream_udp_t *up,
                                       const ss_addr_t *src_addr,
                                       const uint8_t *payload,
                                       size_t len,
                                       void *arg);

#define SS_UPSTREAM_HIGH_WATERMARK (512 * 1024)

ss_upstream_tcp_t *ss_upstream_tcp_open(ss_app_ctx_t *app,
                                        const ss_addr_t *raw_target,
                                        const uint8_t *initial_payload,
                                        size_t initial_len,
                                        ss_upstream_tcp_data_cb on_data,
                                        ss_upstream_tcp_writable_cb on_writable,
                                        ss_upstream_tcp_close_cb on_close,
                                        void *cb_arg);

int    ss_upstream_tcp_send(ss_upstream_tcp_t *up, const uint8_t *data, size_t len);
size_t ss_upstream_tcp_queued_bytes(const ss_upstream_tcp_t *up);
bool   ss_upstream_tcp_is_congested(const ss_upstream_tcp_t *up);
void   ss_upstream_tcp_set_read_paused(ss_upstream_tcp_t *up, bool paused);
void   ss_upstream_tcp_close(ss_upstream_tcp_t *up);

ss_upstream_udp_t *ss_upstream_udp_open(ss_app_ctx_t *app,
                                        ss_upstream_udp_pkt_cb on_pkt,
                                        void *cb_arg);

int  ss_upstream_udp_send(ss_upstream_udp_t *up,
                          const ss_addr_t *raw_target,
                          const uint8_t *payload,
                          size_t payload_len);

void ss_upstream_udp_close(ss_upstream_udp_t *up);

/* Helper to bind an outbound fd to phys_ifindex (skipping loopback destinations) */
void ss_bind_socket_to_phys_if(int fd, const struct sockaddr *dst_sa, unsigned int phys_ifindex);

/* Flush in-memory DNS cache (called on macOS sleep/wake or network interface changes) */
void ss_outbound_clear_dns_cache(void);

#endif /* SS2022_OUTBOUND_H */
