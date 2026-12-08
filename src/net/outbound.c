#include "net/outbound.h"

#include <errno.h>
#include <net/if.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SS_MAX_ADDR_CANDIDATES 6

struct ss_upstream_tcp {
    ss_app_ctx_t *app;
    ss_route_action_t action;
    ss_addr_t target;

    int fd;
    ss_io_t io;
    ss_timer_t timer;
    bool connected;
    bool closing;

    /* Candidate resolved remote addresses for Happy-Eyeballs / dual-stack fallback */
    struct sockaddr_storage candidates[SS_MAX_ADDR_CANDIDATES];
    socklen_t candidate_lens[SS_MAX_ADDR_CANDIDATES];
    size_t candidate_count;
    size_t candidate_idx;

    ss2022_tcp_stream_t ss_stream;
    ss_buf_t pending_plain_tx; /* Plaintext queued before connect/handshake */
    ss_buf_t wire_tx;          /* Bytes ready to write() to outbound socket */
    ss_buf_t wire_rx;          /* Encrypted bytes read() from outbound socket */
    ss_buf_t plain_rx;         /* Decrypted plaintext to deliver to caller */

    ss_upstream_tcp_data_cb on_data;
    ss_upstream_tcp_writable_cb on_writable;
    ss_upstream_tcp_close_cb on_close;
    void *cb_arg;
};

struct ss_upstream_udp {
    ss_app_ctx_t *app;
    int proxy_fd;
    ss_io_t proxy_io;
    struct sockaddr_storage proxy_peer;
    socklen_t proxy_peer_len;
    bool has_proxy_peer;
    ss2022_udp_session_t ss_udp;

    int direct_fd4;
    ss_io_t direct_io4;
    int direct_fd6;
    ss_io_t direct_io6;

    ss_upstream_udp_pkt_cb on_pkt;
    void *cb_arg;
};

static bool sockaddr_is_loopback(const struct sockaddr *sa) {
    if (!sa) return false;
    if (sa->sa_family == AF_INET) {
        uint32_t ip = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
        return (ip >> 24) == 127;
    }
    if (sa->sa_family == AF_INET6) {
        return IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)sa)->sin6_addr);
    }
    return false;
}

void ss_bind_socket_to_phys_if(int fd, const struct sockaddr *dst_sa, unsigned int phys_ifindex) {
    if (fd < 0 || phys_ifindex == 0 || sockaddr_is_loopback(dst_sa)) {
        return;
    }
    if (!dst_sa || dst_sa->sa_family == AF_INET) {
        setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &phys_ifindex, sizeof(phys_ifindex));
    } else if (dst_sa->sa_family == AF_INET6) {
        setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &phys_ifindex, sizeof(phys_ifindex));
    }
}

static void resolve_fakeip_if_needed(ss_app_ctx_t *app, const ss_addr_t *in, ss_addr_t *out) {
    *out = *in;
    if (app && app->fakeip_lookup && in->atyp == SS_ATYP_IPV4) {
        char domain[SS2022_MAX_DOMAIN_LEN + 1];
        if (app->fakeip_lookup(in->u.ipv4, domain, sizeof(domain), app->fakeip_ctx)) {
            out->atyp = SS_ATYP_DOMAIN;
            snprintf(out->u.domain, sizeof(out->u.domain), "%s", domain);
        }
    }
}

static int resolve_host_candidates(const char *host,
                                   uint16_t port,
                                   struct sockaddr_storage *out_addrs,
                                   socklen_t *out_lens,
                                   size_t max_out) {
    ss_addr_t literal;
    if (ss_addr_set_host_port(&literal, host, port) == 0 && literal.atyp != SS_ATYP_DOMAIN) {
        if (ss_addr_to_sockaddr(&literal, &out_addrs[0], &out_lens[0]) == 0) {
            return 1;
        }
        return -1;
    }

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return -1;
    }
    size_t count = 0;
    for (struct addrinfo *ai = res; ai && count < max_out; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) {
            continue;
        }
        memcpy(&out_addrs[count], ai->ai_addr, ai->ai_addrlen);
        out_lens[count] = (socklen_t)ai->ai_addrlen;
        count++;
    }
    freeaddrinfo(res);
    return (count > 0) ? (int)count : -1;
}

static void upstream_tcp_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events);
static int  upstream_tcp_try_next_candidate(ss_upstream_tcp_t *up);

static void upstream_tcp_fail_or_close(ss_upstream_tcp_t *up) {
    if (!up || up->closing) {
        return;
    }
    ss_upstream_tcp_close_cb cb = up->on_close;
    void *arg = up->cb_arg;
    ss_upstream_tcp_close(up);
    if (cb) {
        cb(NULL, arg);
    }
}

static void upstream_tcp_timeout_cb(ss_loop_t *loop, ss_timer_t *t) {
    (void)loop;
    ss_upstream_tcp_t *up = (ss_upstream_tcp_t *)t->arg;
    if (!up || up->connected) {
        return;
    }
    /* Connect attempt timed out; try next IPv6/IPv4 candidate if available */
    if (up->fd >= 0) {
        ss_io_stop(up->app->loop, &up->io);
        close(up->fd);
        up->fd = -1;
    }
    if (upstream_tcp_try_next_candidate(up) != 0) {
        upstream_tcp_fail_or_close(up);
    }
}

static int upstream_tcp_prepare_wire_on_connect(ss_upstream_tcp_t *up) {
    if (up->action == SS_ACTION_PROXY) {
        const uint8_t *init_ptr = ss_buf_read_ptr(&up->pending_plain_tx);
        size_t init_len = ss_buf_readable(&up->pending_plain_tx);
        ssize_t packed = ss2022_tcp_pack_client_handshake(&up->ss_stream,
                                                          &up->target,
                                                          init_ptr,
                                                          init_len,
                                                          &up->wire_tx);
        if (packed < 0) {
            return -1;
        }
        ss_buf_consume(&up->pending_plain_tx, (size_t)packed);
        if (ss_buf_readable(&up->pending_plain_tx) > 0) {
            if (ss2022_tcp_encrypt_chunks(&up->ss_stream,
                                          ss_buf_read_ptr(&up->pending_plain_tx),
                                          ss_buf_readable(&up->pending_plain_tx),
                                          &up->wire_tx) != 0) {
                return -1;
            }
            ss_buf_reset(&up->pending_plain_tx);
        }
    } else {
        if (ss_buf_readable(&up->pending_plain_tx) > 0) {
            if (ss_buf_append(&up->wire_tx,
                              ss_buf_read_ptr(&up->pending_plain_tx),
                              ss_buf_readable(&up->pending_plain_tx)) != 0) {
                return -1;
            }
            ss_buf_reset(&up->pending_plain_tx);
        }
    }
    return 0;
}

static int upstream_tcp_flush_tx(ss_upstream_tcp_t *up) {
    while (ss_buf_readable(&up->wire_tx) > 0) {
        ssize_t n = send(up->fd, ss_buf_read_ptr(&up->wire_tx), ss_buf_readable(&up->wire_tx), 0);
        if (n > 0) {
            ss_buf_consume(&up->wire_tx, (size_t)n);
            up->app->bytes_tx += (uint64_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            return -1;
        }
    }

    uint32_t want = SS_EV_READ | (ss_buf_readable(&up->wire_tx) > 0 ? SS_EV_WRITE : 0);
    ss_io_mod(up->app->loop, &up->io, want);
    return 0;
}

static int upstream_tcp_try_next_candidate(ss_upstream_tcp_t *up) {
    while (up->candidate_idx < up->candidate_count) {
        size_t idx = up->candidate_idx++;
        const struct sockaddr *sa = (const struct sockaddr *)&up->candidates[idx];
        socklen_t salen = up->candidate_lens[idx];

        int fd = socket(sa->sa_family, SOCK_STREAM, 0);
        if (fd < 0) {
            continue;
        }
        ss_set_cloexec(fd);
        ss_set_nonblocking(fd);
        ss_set_nosigpipe(fd);
        ss_set_tcp_nodelay(fd);
        ss_bind_socket_to_phys_if(fd, sa, up->app->phys_ifindex);

        int rc = connect(fd, sa, salen);
        if (rc == 0) {
            up->fd = fd;
            up->connected = true;
            if (upstream_tcp_prepare_wire_on_connect(up) != 0) {
                close(fd);
                up->fd = -1;
                return -1;
            }
            uint32_t ev = SS_EV_READ | (ss_buf_readable(&up->wire_tx) > 0 ? SS_EV_WRITE : 0);
            ss_io_start(up->app->loop, &up->io, fd, ev, upstream_tcp_io_cb, up);
            if (ss_buf_readable(&up->wire_tx) > 0) {
                if (upstream_tcp_flush_tx(up) != 0) {
                    return -1;
                }
            }
            return 0;
        }
        if (errno == EINPROGRESS) {
            up->fd = fd;
            up->connected = false;
            ss_io_start(up->app->loop, &up->io, fd, SS_EV_READ | SS_EV_WRITE, upstream_tcp_io_cb, up);
            ss_timer_start(up->app->loop, &up->timer, 6000, false, upstream_tcp_timeout_cb, up);
            return 0;
        }
        close(fd);
    }
    return -1;
}

static void upstream_tcp_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    ss_upstream_tcp_t *up = (ss_upstream_tcp_t *)w->arg;
    if (!up || up->closing) {
        return;
    }

    if (!up->connected) {
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(up->fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
            ss_timer_stop(up->app->loop, &up->timer);
            ss_io_stop(up->app->loop, &up->io);
            close(up->fd);
            up->fd = -1;
            if (upstream_tcp_try_next_candidate(up) != 0) {
                upstream_tcp_fail_or_close(up);
            }
            return;
        }
        ss_timer_stop(up->app->loop, &up->timer);
        up->connected = true;
        if (upstream_tcp_prepare_wire_on_connect(up) != 0) {
            upstream_tcp_fail_or_close(up);
            return;
        }
        if (upstream_tcp_flush_tx(up) != 0) {
            upstream_tcp_fail_or_close(up);
            return;
        }
        if (up->on_writable && !ss_upstream_tcp_is_congested(up)) {
            up->on_writable(up, up->cb_arg);
            if (up->closing) return;
        }
        if (!(events & SS_EV_READ)) {
            return;
        }
    }

    if (events & SS_EV_WRITE) {
        bool was_congested = ss_upstream_tcp_is_congested(up);
        if (upstream_tcp_flush_tx(up) != 0) {
            upstream_tcp_fail_or_close(up);
            return;
        }
        if (was_congested && !ss_upstream_tcp_is_congested(up) && up->on_writable) {
            up->on_writable(up, up->cb_arg);
            if (up->closing) return;
        }
    }

    if (events & (SS_EV_READ | SS_EV_EOF | SS_EV_ERROR)) {
        uint8_t rbuf[32768];
        bool saw_eof = false;
        while (1) {
            ssize_t n = recv(up->fd, rbuf, sizeof(rbuf), 0);
            if (n > 0) {
                up->app->bytes_rx += (uint64_t)n;
                if (up->action == SS_ACTION_PROXY) {
                    if (ss_buf_append(&up->wire_rx, rbuf, (size_t)n) != 0 ||
                        ss2022_tcp_decrypt_feed(&up->ss_stream, &up->wire_rx, &up->plain_rx) != 0) {
                        upstream_tcp_fail_or_close(up);
                        return;
                    }
                    if (ss_buf_readable(&up->plain_rx) > 0 && up->on_data) {
                        up->on_data(up, ss_buf_read_ptr(&up->plain_rx), ss_buf_readable(&up->plain_rx), up->cb_arg);
                        if (up->closing) return;
                        ss_buf_reset(&up->plain_rx);
                    }
                } else {
                    if (up->on_data) {
                        up->on_data(up, rbuf, (size_t)n, up->cb_arg);
                        if (up->closing) return;
                    }
                }
            } else if (n == 0) {
                saw_eof = true;
                break;
            } else if (errno == EINTR) {
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            } else {
                upstream_tcp_fail_or_close(up);
                return;
            }
        }
        if (saw_eof) {
            upstream_tcp_fail_or_close(up);
            return;
        }
    }
}

ss_upstream_tcp_t *ss_upstream_tcp_open(ss_app_ctx_t *app,
                                        const ss_addr_t *raw_target,
                                        const uint8_t *initial_payload,
                                        size_t initial_len,
                                        ss_upstream_tcp_data_cb on_data,
                                        ss_upstream_tcp_writable_cb on_writable,
                                        ss_upstream_tcp_close_cb on_close,
                                        void *cb_arg) {
    if (!app || !raw_target) {
        return NULL;
    }
    ss_addr_t target;
    resolve_fakeip_if_needed(app, raw_target, &target);

    ss_route_action_t act = ss_router_decide(app->router, &target);
    char tstr[320];
    ss_addr_format(&target, tstr, sizeof(tstr));

    if (act == SS_ACTION_REJECT) {
        LOG_INFO("REJECT TCP -> %s", tstr);
        return NULL;
    }

    ss_upstream_tcp_t *up = (ss_upstream_tcp_t *)calloc(1, sizeof(*up));
    if (!up) {
        return NULL;
    }
    up->app = app;
    up->action = act;
    up->target = target;
    up->fd = -1;
    up->on_data = on_data;
    up->on_writable = on_writable;
    up->on_close = on_close;
    up->cb_arg = cb_arg;

    ss_buf_init(&up->pending_plain_tx, initial_len > 0 ? initial_len : 1024);
    ss_buf_init(&up->wire_tx, 8192);
    ss_buf_init(&up->wire_rx, 8192);
    ss_buf_init(&up->plain_rx, 8192);
    if (initial_len > 0 && initial_payload) {
        ss_buf_append(&up->pending_plain_tx, initial_payload, initial_len);
    }

    int ncand = -1;
    if (act == SS_ACTION_PROXY) {
        const ss_node_t *node = ss_config_active_node(app->cfg);
        if (!node || ss2022_tcp_stream_init(&up->ss_stream, node) != 0) {
            ss_upstream_tcp_close(up);
            return NULL;
        }
        ncand = resolve_host_candidates(node->server,
                                        node->server_port,
                                        up->candidates,
                                        up->candidate_lens,
                                        SS_MAX_ADDR_CANDIDATES);
        LOG_DEBUG("PROXY TCP -> %s via [%s] (%s:%u)", tstr, node->name, node->server, node->server_port);
    } else {
        if (target.atyp == SS_ATYP_DOMAIN) {
            ncand = resolve_host_candidates(target.u.domain,
                                            target.port,
                                            up->candidates,
                                            up->candidate_lens,
                                            SS_MAX_ADDR_CANDIDATES);
        } else {
            if (ss_addr_to_sockaddr(&target, &up->candidates[0], &up->candidate_lens[0]) == 0) {
                ncand = 1;
            }
        }
        LOG_DEBUG("DIRECT TCP -> %s", tstr);
    }

    if (ncand <= 0) {
        LOG_WARN("DNS/address resolution failed for TCP -> %s", tstr);
        ss_upstream_tcp_close(up);
        return NULL;
    }
    up->candidate_count = (size_t)ncand;
    up->candidate_idx = 0;

    app->active_tcp_tunnels++;
    app->total_tcp_connections++;

    if (upstream_tcp_try_next_candidate(up) != 0) {
        ss_upstream_tcp_close(up);
        return NULL;
    }
    return up;
}

int ss_upstream_tcp_send(ss_upstream_tcp_t *up, const uint8_t *data, size_t len) {
    if (!up || up->closing) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }
    if (!up->connected) {
        return ss_buf_append(&up->pending_plain_tx, data, len);
    }
    if (up->action == SS_ACTION_PROXY) {
        if (ss2022_tcp_encrypt_chunks(&up->ss_stream, data, len, &up->wire_tx) != 0) {
            return -1;
        }
    } else {
        if (ss_buf_append(&up->wire_tx, data, len) != 0) {
            return -1;
        }
    }
    return upstream_tcp_flush_tx(up);
}

size_t ss_upstream_tcp_queued_bytes(const ss_upstream_tcp_t *up) {
    if (!up) return 0;
    return ss_buf_readable(&up->pending_plain_tx) + ss_buf_readable(&up->wire_tx);
}

bool ss_upstream_tcp_is_congested(const ss_upstream_tcp_t *up) {
    return ss_upstream_tcp_queued_bytes(up) >= SS_UPSTREAM_HIGH_WATERMARK;
}

void ss_upstream_tcp_close(ss_upstream_tcp_t *up) {
    if (!up || up->closing) {
        return;
    }
    up->closing = true;
    up->on_data = NULL;
    up->on_writable = NULL;
    up->on_close = NULL;

    ss_timer_stop(up->app->loop, &up->timer);
    if (up->fd >= 0) {
        ss_io_stop(up->app->loop, &up->io);
        close(up->fd);
        up->fd = -1;
    }
    if (up->app->active_tcp_tunnels > 0) {
        up->app->active_tcp_tunnels--;
    }
    ss2022_tcp_stream_free(&up->ss_stream);
    ss_buf_free(&up->pending_plain_tx);
    ss_buf_free(&up->wire_tx);
    ss_buf_free(&up->wire_rx);
    ss_buf_free(&up->plain_rx);
    free(up);
}

/* ---------------- UDP Upstream ---------------- */

static void upstream_udp_proxy_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    ss_upstream_udp_t *up = (ss_upstream_udp_t *)w->arg;
    uint8_t wire[65536];
    uint8_t plain[65536];
    while (1) {
        ssize_t n = recv(up->proxy_fd, wire, sizeof(wire), 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        up->app->bytes_rx += (uint64_t)n;
        ss_addr_t src;
        ssize_t plen = ss2022_udp_unpack_server_packet(&up->ss_udp, wire, (size_t)n, &src, plain, sizeof(plain));
        if (plen >= 0 && up->on_pkt) {
            up->on_pkt(up, &src, plain, (size_t)plen, up->cb_arg);
        }
    }
}

static void upstream_udp_direct_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    ss_upstream_udp_t *up = (ss_upstream_udp_t *)w->arg;
    uint8_t buf[65536];
    while (1) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(w->fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &flen);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        up->app->bytes_rx += (uint64_t)n;
        ss_addr_t src;
        if (ss_addr_from_sockaddr(&src, (struct sockaddr *)&from) == 0 && up->on_pkt) {
            up->on_pkt(up, &src, buf, (size_t)n, up->cb_arg);
        }
    }
}

ss_upstream_udp_t *ss_upstream_udp_open(ss_app_ctx_t *app,
                                        ss_upstream_udp_pkt_cb on_pkt,
                                        void *cb_arg) {
    if (!app) return NULL;
    ss_upstream_udp_t *up = (ss_upstream_udp_t *)calloc(1, sizeof(*up));
    if (!up) return NULL;
    up->app = app;
    up->proxy_fd = -1;
    up->direct_fd4 = -1;
    up->direct_fd6 = -1;
    up->on_pkt = on_pkt;
    up->cb_arg = cb_arg;

    const ss_node_t *node = ss_config_active_node(app->cfg);
    if (node && ss2022_udp_session_init(&up->ss_udp, node) == 0) {
        struct sockaddr_storage cands[2];
        socklen_t lens[2];
        if (resolve_host_candidates(node->server, node->server_port, cands, lens, 2) > 0) {
            up->proxy_peer = cands[0];
            up->proxy_peer_len = lens[0];
            int fd = socket(cands[0].ss_family, SOCK_DGRAM, 0);
            if (fd >= 0) {
                ss_set_cloexec(fd);
                ss_set_nonblocking(fd);
                ss_bind_socket_to_phys_if(fd, (struct sockaddr *)&cands[0], app->phys_ifindex);
                if (connect(fd, (struct sockaddr *)&cands[0], lens[0]) == 0) {
                    up->proxy_fd = fd;
                    up->has_proxy_peer = true;
                    ss_io_start(app->loop, &up->proxy_io, fd, SS_EV_READ, upstream_udp_proxy_io_cb, up);
                } else {
                    close(fd);
                }
            }
        }
    }
    return up;
}

int ss_upstream_udp_send(ss_upstream_udp_t *up,
                         const ss_addr_t *raw_target,
                         const uint8_t *payload,
                         size_t payload_len) {
    if (!up || !raw_target) return -1;
    ss_addr_t target;
    resolve_fakeip_if_needed(up->app, raw_target, &target);
    ss_route_action_t act = ss_router_decide(up->app->router, &target);
    if (act == SS_ACTION_REJECT) {
        return -1;
    }

    if (act == SS_ACTION_PROXY) {
        if (up->proxy_fd < 0) return -1;
        uint8_t wire[65536];
        ssize_t wlen = ss2022_udp_pack_client_packet(&up->ss_udp, &target, payload, payload_len, wire, sizeof(wire));
        if (wlen < 0) return -1;
        ssize_t s = send(up->proxy_fd, wire, (size_t)wlen, 0);
        if (s > 0) up->app->bytes_tx += (uint64_t)s;
        return (s == wlen) ? 0 : -1;
    }

    /* Direct UDP */
    struct sockaddr_storage dst_ss;
    socklen_t dst_len = 0;
    if (target.atyp == SS_ATYP_DOMAIN) {
        struct sockaddr_storage cands[1];
        socklen_t lens[1];
        if (resolve_host_candidates(target.u.domain, target.port, cands, lens, 1) <= 0) {
            return -1;
        }
        dst_ss = cands[0];
        dst_len = lens[0];
    } else if (ss_addr_to_sockaddr(&target, &dst_ss, &dst_len) != 0) {
        return -1;
    }

    int *pfd = (dst_ss.ss_family == AF_INET6) ? &up->direct_fd6 : &up->direct_fd4;
    ss_io_t *pio = (dst_ss.ss_family == AF_INET6) ? &up->direct_io6 : &up->direct_io4;
    if (*pfd < 0) {
        int fd = socket(dst_ss.ss_family, SOCK_DGRAM, 0);
        if (fd < 0) return -1;
        ss_set_cloexec(fd);
        ss_set_nonblocking(fd);
        ss_bind_socket_to_phys_if(fd, (struct sockaddr *)&dst_ss, up->app->phys_ifindex);
        *pfd = fd;
        ss_io_start(up->app->loop, pio, fd, SS_EV_READ, upstream_udp_direct_io_cb, up);
    }
    ssize_t s = sendto(*pfd, payload, payload_len, 0, (struct sockaddr *)&dst_ss, dst_len);
    if (s > 0) up->app->bytes_tx += (uint64_t)s;
    return (s == (ssize_t)payload_len) ? 0 : -1;
}

void ss_upstream_udp_close(ss_upstream_udp_t *up) {
    if (!up) return;
    if (up->proxy_fd >= 0) {
        ss_io_stop(up->app->loop, &up->proxy_io);
        close(up->proxy_fd);
    }
    if (up->direct_fd4 >= 0) {
        ss_io_stop(up->app->loop, &up->direct_io4);
        close(up->direct_fd4);
    }
    if (up->direct_fd6 >= 0) {
        ss_io_stop(up->app->loop, &up->direct_io6);
        close(up->direct_fd6);
    }
    ss2022_udp_session_free(&up->ss_udp);
    free(up);
}
