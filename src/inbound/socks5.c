#include "inbound/inbound.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SS_CLIENT_HIGH_WATERMARK (512 * 1024)

typedef enum {
    IN_STATE_DETECT_PROTO = 0,
    IN_STATE_SOCKS5_GREETING,
    IN_STATE_SOCKS5_REQUEST,
    IN_STATE_HTTP_HEADER,
    IN_STATE_STREAMING,
    IN_STATE_SOCKS5_UDP_ASSOC,
    IN_STATE_FLUSH_AND_CLOSE,
} inbound_state_t;

typedef struct {
    ss_app_ctx_t *app;
    int fd;
    ss_io_t io;
    inbound_state_t state;
    bool closing;

    ss_buf_t rx_buf;
    ss_buf_t tx_buf;
    ss_upstream_tcp_t *up_tcp;

    /* SOCKS5 UDP ASSOCIATE state */
    int udp_fd;
    ss_io_t udp_io;
    struct sockaddr_storage udp_client_addr;
    socklen_t udp_client_len;
    bool has_udp_client;
    ss_upstream_udp_t *up_udp;
} ss_client_conn_t;

struct ss_inbound_server {
    ss_app_ctx_t *app;
    int fds[4];
    ss_io_t ios[4];
    bool socks5_only[4];
    size_t listener_count;
};

static void client_conn_close(ss_client_conn_t *c) {
    if (!c || c->closing) {
        return;
    }
    c->closing = true;
    if (c->up_tcp) {
        ss_upstream_tcp_t *up = c->up_tcp;
        c->up_tcp = NULL;
        ss_upstream_tcp_close(up);
    }
    if (c->up_udp) {
        ss_upstream_udp_t *u = c->up_udp;
        c->up_udp = NULL;
        ss_upstream_udp_close(u);
    }
    if (c->udp_fd >= 0) {
        ss_io_stop(c->app->loop, &c->udp_io);
        close(c->udp_fd);
        c->udp_fd = -1;
    }
    if (c->fd >= 0) {
        ss_io_stop(c->app->loop, &c->io);
        close(c->fd);
        c->fd = -1;
    }
    ss_buf_free(&c->rx_buf);
    ss_buf_free(&c->tx_buf);
    free(c);
}

static void client_update_io_events(ss_client_conn_t *c) {
    if (!c || c->closing || c->fd < 0) return;
    uint32_t ev = 0;
    bool pause_read = (c->up_tcp && ss_upstream_tcp_is_congested(c->up_tcp)) ||
                      (c->state == IN_STATE_FLUSH_AND_CLOSE);
    if (!pause_read) {
        ev |= SS_EV_READ;
    }
    if (ss_buf_readable(&c->tx_buf) > 0) {
        ev |= SS_EV_WRITE;
    }
    ss_io_mod(c->app->loop, &c->io, ev);
}

static int client_flush_tx(ss_client_conn_t *c) {
    while (ss_buf_readable(&c->tx_buf) > 0) {
        ssize_t n = send(c->fd, ss_buf_read_ptr(&c->tx_buf), ss_buf_readable(&c->tx_buf), 0);
        if (n > 0) {
            ss_buf_consume(&c->tx_buf, (size_t)n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            return -1;
        }
    }
    if (c->state == IN_STATE_FLUSH_AND_CLOSE && ss_buf_readable(&c->tx_buf) == 0) {
        return -1; /* Signal caller to close cleanly */
    }
    client_update_io_events(c);
    return 0;
}

static void on_upstream_tcp_data(ss_upstream_tcp_t *up, const uint8_t *data, size_t len, void *arg) {
    (void)up;
    ss_client_conn_t *c = (ss_client_conn_t *)arg;
    if (!c || c->closing) return;
    if (ss_buf_append(&c->tx_buf, data, len) != 0) {
        client_conn_close(c);
        return;
    }
    if (client_flush_tx(c) != 0) {
        client_conn_close(c);
    }
}

static void on_upstream_tcp_writable(ss_upstream_tcp_t *up, void *arg) {
    (void)up;
    ss_client_conn_t *c = (ss_client_conn_t *)arg;
    if (!c || c->closing) return;
    client_update_io_events(c);
}

static void on_upstream_tcp_close(ss_upstream_tcp_t *up, void *arg) {
    (void)up;
    ss_client_conn_t *c = (ss_client_conn_t *)arg;
    if (!c || c->closing) return;
    c->up_tcp = NULL;
    if (ss_buf_readable(&c->tx_buf) > 0) {
        c->state = IN_STATE_FLUSH_AND_CLOSE;
        if (client_flush_tx(c) != 0) {
            client_conn_close(c);
        }
    } else {
        client_conn_close(c);
    }
}

/* SOCKS5 UDP ASSOCIATE callbacks */
static void on_socks5_upstream_udp_pkt(ss_upstream_udp_t *up,
                                       const ss_addr_t *src_addr,
                                       const uint8_t *payload,
                                       size_t len,
                                       void *arg) {
    (void)up;
    ss_client_conn_t *c = (ss_client_conn_t *)arg;
    if (!c || c->closing || c->udp_fd < 0 || !c->has_udp_client) return;

    uint8_t pkt[65536];
    pkt[0] = 0x00;
    pkt[1] = 0x00;
    pkt[2] = 0x00; /* FRAG = 0 */
    int alen = ss_addr_encode_socks(src_addr, pkt + 3, 270);
    if (alen <= 0 || 3 + (size_t)alen + len > sizeof(pkt)) {
        return;
    }
    if (len > 0) {
        memcpy(pkt + 3 + alen, payload, len);
    }
    sendto(c->udp_fd, pkt, 3 + (size_t)alen + len, 0,
           (struct sockaddr *)&c->udp_client_addr, c->udp_client_len);
}

static void on_socks5_local_udp_io(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    ss_client_conn_t *c = (ss_client_conn_t *)w->arg;
    if (!c || c->closing || !c->up_udp) return;

    uint8_t buf[65536];
    while (1) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(c->udp_fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &flen);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        if (n < 7 || buf[0] != 0x00 || buf[1] != 0x00 || buf[2] != 0x00) {
            /* Drop fragmented or malformed SOCKS5 UDP datagrams */
            continue;
        }
        c->udp_client_addr = from;
        c->udp_client_len = flen;
        c->has_udp_client = true;

        ss_addr_t target;
        int alen = ss_addr_decode_socks(&target, buf + 3, (size_t)n - 3);
        if (alen <= 0) continue;

        const uint8_t *payload = buf + 3 + alen;
        size_t plen = (size_t)n - 3 - (size_t)alen;
        ss_upstream_udp_send(c->up_udp, &target, payload, plen);
    }
}

static int setup_socks5_udp_associate(ss_client_conn_t *c) {
    struct sockaddr_storage local_ss;
    socklen_t slen = sizeof(local_ss);
    if (getsockname(c->fd, (struct sockaddr *)&local_ss, &slen) < 0) {
        return -1;
    }
    if (local_ss.ss_family == AF_INET) {
        ((struct sockaddr_in *)&local_ss)->sin_port = 0;
    } else if (local_ss.ss_family == AF_INET6) {
        ((struct sockaddr_in6 *)&local_ss)->sin6_port = 0;
    } else {
        return -1;
    }

    int ufd = socket(local_ss.ss_family, SOCK_DGRAM, 0);
    if (ufd < 0) return -1;
    ss_set_cloexec(ufd);
    ss_set_nonblocking(ufd);
    if (bind(ufd, (struct sockaddr *)&local_ss, slen) < 0) {
        close(ufd);
        return -1;
    }
    slen = sizeof(local_ss);
    if (getsockname(ufd, (struct sockaddr *)&local_ss, &slen) < 0) {
        close(ufd);
        return -1;
    }

    c->up_udp = ss_upstream_udp_open(c->app, on_socks5_upstream_udp_pkt, c);
    if (!c->up_udp) {
        close(ufd);
        return -1;
    }
    c->udp_fd = ufd;
    ss_io_start(c->app->loop, &c->udp_io, ufd, SS_EV_READ, on_socks5_local_udp_io, c);

    ss_addr_t bnd_addr;
    ss_addr_from_sockaddr(&bnd_addr, (struct sockaddr *)&local_ss);
    uint8_t reply[32];
    reply[0] = 0x05;
    reply[1] = 0x00;
    reply[2] = 0x00;
    int alen = ss_addr_encode_socks(&bnd_addr, reply + 3, sizeof(reply) - 3);
    if (alen <= 0) return -1;
    ss_buf_append(&c->tx_buf, reply, 3 + (size_t)alen);
    c->state = IN_STATE_SOCKS5_UDP_ASSOC;
    return 0;
}

static int client_process_rx(ss_client_conn_t *c) {
    while (ss_buf_readable(&c->rx_buf) > 0) {
        if (c->state == IN_STATE_DETECT_PROTO) {
            uint8_t first = ss_buf_read_ptr(&c->rx_buf)[0];
            c->state = (first == 0x05) ? IN_STATE_SOCKS5_GREETING : IN_STATE_HTTP_HEADER;
        }

        if (c->state == IN_STATE_SOCKS5_GREETING) {
            size_t avail = ss_buf_readable(&c->rx_buf);
            const uint8_t *p = ss_buf_read_ptr(&c->rx_buf);
            if (p[0] != 0x05) {
                return -1;
            }
            if (avail < 2) {
                return 0;
            }
            size_t nmethods = p[1];
            if (nmethods == 0) {
                return -1;
            }
            if (avail < 2 + nmethods) {
                return 0;
            }
            bool has_noauth = false;
            for (size_t i = 0; i < nmethods; i++) {
                if (p[2 + i] == 0x00) {
                    has_noauth = true;
                    break;
                }
            }
            ss_buf_consume(&c->rx_buf, 2 + nmethods);
            if (!has_noauth) {
                uint8_t no_acc[2] = {0x05, 0xFF};
                ss_buf_append(&c->tx_buf, no_acc, 2);
                c->state = IN_STATE_FLUSH_AND_CLOSE;
                return 0;
            }
            uint8_t ok[2] = {0x05, 0x00};
            ss_buf_append(&c->tx_buf, ok, 2);
            c->state = IN_STATE_SOCKS5_REQUEST;
            continue;
        }

        if (c->state == IN_STATE_SOCKS5_REQUEST) {
            size_t avail = ss_buf_readable(&c->rx_buf);
            const uint8_t *p = ss_buf_read_ptr(&c->rx_buf);
            if (avail < 4) {
                return 0;
            }
            if (p[0] != 0x05) {
                return -1;
            }
            uint8_t cmd = p[1];
            uint8_t atyp = p[3];
            if (atyp != SS_ATYP_IPV4 && atyp != SS_ATYP_DOMAIN && atyp != SS_ATYP_IPV6) {
                uint8_t err_rep[10] = {0x05, 0x08, 0x00, 0x01, 0,0,0,0, 0,0};
                ss_buf_append(&c->tx_buf, err_rep, sizeof(err_rep));
                c->state = IN_STATE_FLUSH_AND_CLOSE;
                ss_buf_reset(&c->rx_buf);
                return 0;
            }
            if (atyp == SS_ATYP_DOMAIN && avail >= 5 && p[4] == 0) {
                return -1;
            }
            ss_addr_t target;
            int alen = ss_addr_decode_socks(&target, p + 3, avail - 3);
            if (alen < 0) {
                if (avail > 270) return -1;
                return 0; /* wait for complete address */
            }
            ss_buf_consume(&c->rx_buf, 3 + (size_t)alen);

            if (cmd == 0x01) { /* CONNECT */
                c->up_tcp = ss_upstream_tcp_open(c->app,
                                                 &target,
                                                 ss_buf_read_ptr(&c->rx_buf),
                                                 ss_buf_readable(&c->rx_buf),
                                                 on_upstream_tcp_data,
                                                 on_upstream_tcp_writable,
                                                 on_upstream_tcp_close,
                                                 c);
                ss_buf_reset(&c->rx_buf);
                if (!c->up_tcp) {
                    uint8_t err_rep[10] = {0x05, 0x05, 0x00, 0x01, 0,0,0,0, 0,0};
                    ss_buf_append(&c->tx_buf, err_rep, sizeof(err_rep));
                    c->state = IN_STATE_FLUSH_AND_CLOSE;
                    return 0;
                }
                uint8_t ok_rep[10] = {0x05, 0x00, 0x00, 0x01, 0,0,0,0, 0,0};
                ss_buf_append(&c->tx_buf, ok_rep, sizeof(ok_rep));
                c->state = IN_STATE_STREAMING;
                return 0;
            } else if (cmd == 0x03) { /* UDP ASSOCIATE */
                ss_buf_reset(&c->rx_buf);
                if (setup_socks5_udp_associate(c) != 0) {
                    uint8_t err_rep[10] = {0x05, 0x01, 0x00, 0x01, 0,0,0,0, 0,0};
                    ss_buf_append(&c->tx_buf, err_rep, sizeof(err_rep));
                    c->state = IN_STATE_FLUSH_AND_CLOSE;
                }
                return 0;
            } else {
                uint8_t err_rep[10] = {0x05, 0x07, 0x00, 0x01, 0,0,0,0, 0,0};
                ss_buf_append(&c->tx_buf, err_rep, sizeof(err_rep));
                c->state = IN_STATE_FLUSH_AND_CLOSE;
                ss_buf_reset(&c->rx_buf);
                return 0;
            }
        }

        if (c->state == IN_STATE_HTTP_HEADER) {
            ss_addr_t target;
            ss_buf_t init_payload;
            ss_buf_init(&init_payload, 2048);
            bool close_after = false;

            int rc = ss_inbound_handle_http_header(c->app,
                                                   &c->rx_buf,
                                                   &c->tx_buf,
                                                   &target,
                                                   &init_payload,
                                                   &close_after);
            if (rc == 0) {
                ss_buf_free(&init_payload);
                return 0;
            }
            if (rc < 0) {
                ss_buf_free(&init_payload);
                return -1;
            }
            if (rc == 1) {
                ss_buf_free(&init_payload);
                if (close_after) {
                    c->state = IN_STATE_FLUSH_AND_CLOSE;
                }
                return 0;
            }
            /* rc == 2: open upstream tunnel */
            c->up_tcp = ss_upstream_tcp_open(c->app,
                                             &target,
                                             ss_buf_read_ptr(&init_payload),
                                             ss_buf_readable(&init_payload),
                                             on_upstream_tcp_data,
                                             on_upstream_tcp_writable,
                                             on_upstream_tcp_close,
                                             c);
            ss_buf_free(&init_payload);
            if (!c->up_tcp) {
                ss_buf_reset(&c->tx_buf);
                const char *bad_gw = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
                ss_buf_append(&c->tx_buf, bad_gw, strlen(bad_gw));
                c->state = IN_STATE_FLUSH_AND_CLOSE;
                return 0;
            }
            c->state = IN_STATE_STREAMING;
            return 0;
        }

        if (c->state == IN_STATE_STREAMING) {
            if (!c->up_tcp) {
                return -1;
            }
            if (ss_upstream_tcp_send(c->up_tcp,
                                     ss_buf_read_ptr(&c->rx_buf),
                                     ss_buf_readable(&c->rx_buf)) != 0) {
                return -1;
            }
            ss_buf_reset(&c->rx_buf);
            return 0;
        }

        if (c->state == IN_STATE_SOCKS5_UDP_ASSOC || c->state == IN_STATE_FLUSH_AND_CLOSE) {
            ss_buf_reset(&c->rx_buf);
            return 0;
        }
    }
    return 0;
}

static void client_conn_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    ss_client_conn_t *c = (ss_client_conn_t *)w->arg;
    if (!c || c->closing) return;

    if (events & SS_EV_WRITE) {
        if (client_flush_tx(c) != 0) {
            client_conn_close(c);
            return;
        }
    }

    if (events & (SS_EV_READ | SS_EV_EOF | SS_EV_ERROR)) {
        uint8_t buf[32768];
        bool saw_eof = false;
        while (1) {
            if (c->up_tcp && ss_upstream_tcp_is_congested(c->up_tcp)) {
                break;
            }
            ssize_t n = recv(c->fd, buf, sizeof(buf), 0);
            if (n > 0) {
                if (ss_buf_append(&c->rx_buf, buf, (size_t)n) != 0 ||
                    client_process_rx(c) != 0) {
                    client_conn_close(c);
                    return;
                }
                if (c->closing) return;
            } else if (n == 0) {
                saw_eof = true;
                break;
            } else if (errno == EINTR) {
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            } else {
                client_conn_close(c);
                return;
            }
        }
        if (ss_buf_readable(&c->tx_buf) > 0) {
            if (client_flush_tx(c) != 0) {
                client_conn_close(c);
                return;
            }
        }
        if (saw_eof) {
            client_conn_close(c);
            return;
        }
        client_update_io_events(c);
    }
}

void ss_inbound_accept_client(ss_app_ctx_t *app, int client_fd, bool socks5_only) {
    ss_set_cloexec(client_fd);
    ss_set_nonblocking(client_fd);
    ss_set_nosigpipe(client_fd);
    ss_set_tcp_nodelay(client_fd);

    ss_client_conn_t *c = (ss_client_conn_t *)calloc(1, sizeof(*c));
    if (!c) {
        close(client_fd);
        return;
    }
    c->app = app;
    c->fd = client_fd;
    c->udp_fd = -1;
    c->state = socks5_only ? IN_STATE_SOCKS5_GREETING : IN_STATE_DETECT_PROTO;
    ss_buf_init(&c->rx_buf, 4096);
    ss_buf_init(&c->tx_buf, 4096);
    ss_io_start(app->loop, &c->io, client_fd, SS_EV_READ, client_conn_io_cb, c);
}

typedef struct {
    ss_inbound_server_t *srv;
    size_t idx;
} listener_slot_t;

static void listener_accept_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    ss_inbound_server_t *srv = (ss_inbound_server_t *)w->arg;
    bool socks5_only = false;
    for (size_t i = 0; i < srv->listener_count; i++) {
        if (&srv->ios[i] == w) {
            socks5_only = srv->socks5_only[i];
            break;
        }
    }
    while (1) {
        struct sockaddr_storage peer;
        socklen_t plen = sizeof(peer);
        int cfd = accept(w->fd, (struct sockaddr *)&peer, &plen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        ss_inbound_accept_client(srv->app, cfd, socks5_only);
    }
}

static int bind_one_listener(int family, const char *bind_ip, uint16_t port) {
    int fd = socket(family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    ss_set_cloexec(fd);
    ss_set_nonblocking(fd);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (family == AF_INET6) {
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    }

    if (family == AF_INET) {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_len = sizeof(sin);
        sin.sin_family = AF_INET;
        sin.sin_port = htons(port);
        if (inet_pton(AF_INET, bind_ip, &sin.sin_addr) != 1 ||
            bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0 ||
            listen(fd, 256) < 0) {
            close(fd);
            return -1;
        }
    } else {
        struct sockaddr_in6 sin6;
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_len = sizeof(sin6);
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(port);
        if (inet_pton(AF_INET6, bind_ip, &sin6.sin6_addr) != 1 ||
            bind(fd, (struct sockaddr *)&sin6, sizeof(sin6)) < 0 ||
            listen(fd, 256) < 0) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

ss_inbound_server_t *ss_inbound_start(ss_app_ctx_t *app, char *err, size_t err_len) {
    if (!app) return NULL;
    ss_inbound_server_t *srv = (ss_inbound_server_t *)calloc(1, sizeof(*srv));
    if (!srv) return NULL;
    srv->app = app;
    for (size_t i = 0; i < 4; i++) srv->fds[i] = -1;

    const char *v4_ip = app->cfg->allow_lan ? "0.0.0.0" : "127.0.0.1";
    const char *v6_ip = app->cfg->allow_lan ? "::" : "::1";

    if (app->cfg->mixed_port > 0) {
        int fd4 = bind_one_listener(AF_INET, v4_ip, app->cfg->mixed_port);
        if (fd4 < 0) {
            if (err) snprintf(err, err_len, "failed to bind Mixed proxy on %s:%u (%s)",
                              v4_ip, app->cfg->mixed_port, strerror(errno));
            ss_inbound_stop(srv);
            return NULL;
        }
        size_t idx = srv->listener_count++;
        srv->fds[idx] = fd4;
        srv->socks5_only[idx] = false;
        ss_io_start(app->loop, &srv->ios[idx], fd4, SS_EV_READ, listener_accept_cb, srv);
        LOG_INFO("Mixed Proxy (SOCKS5 + HTTP + HTTPS + PAC) listening on %s:%u", v4_ip, app->cfg->mixed_port);

        if (app->cfg->enable_ipv6_inbound) {
            int fd6 = bind_one_listener(AF_INET6, v6_ip, app->cfg->mixed_port);
            if (fd6 >= 0) {
                idx = srv->listener_count++;
                srv->fds[idx] = fd6;
                srv->socks5_only[idx] = false;
                ss_io_start(app->loop, &srv->ios[idx], fd6, SS_EV_READ, listener_accept_cb, srv);
                LOG_INFO("Mixed Proxy (IPv6) listening on [%s]:%u", v6_ip, app->cfg->mixed_port);
            }
        }
    }

    if (app->cfg->socks_port > 0 && app->cfg->socks_port != app->cfg->mixed_port) {
        int fd4 = bind_one_listener(AF_INET, v4_ip, app->cfg->socks_port);
        if (fd4 < 0) {
            if (err) snprintf(err, err_len, "failed to bind SOCKS5 proxy on %s:%u (%s)",
                              v4_ip, app->cfg->socks_port, strerror(errno));
            ss_inbound_stop(srv);
            return NULL;
        }
        size_t idx = srv->listener_count++;
        srv->fds[idx] = fd4;
        srv->socks5_only[idx] = true;
        ss_io_start(app->loop, &srv->ios[idx], fd4, SS_EV_READ, listener_accept_cb, srv);
        LOG_INFO("Dedicated SOCKS5 Proxy (TCP + UDP ASSOCIATE) listening on %s:%u", v4_ip, app->cfg->socks_port);

        if (app->cfg->enable_ipv6_inbound) {
            int fd6 = bind_one_listener(AF_INET6, v6_ip, app->cfg->socks_port);
            if (fd6 >= 0) {
                idx = srv->listener_count++;
                srv->fds[idx] = fd6;
                srv->socks5_only[idx] = true;
                ss_io_start(app->loop, &srv->ios[idx], fd6, SS_EV_READ, listener_accept_cb, srv);
                LOG_INFO("Dedicated SOCKS5 Proxy (IPv6) listening on [%s]:%u", v6_ip, app->cfg->socks_port);
            }
        }
    }

    return srv;
}

void ss_inbound_stop(ss_inbound_server_t *srv) {
    if (!srv) return;
    for (size_t i = 0; i < srv->listener_count; i++) {
        if (srv->fds[i] >= 0) {
            ss_io_stop(srv->app->loop, &srv->ios[i]);
            close(srv->fds[i]);
            srv->fds[i] = -1;
        }
    }
    free(srv);
}
