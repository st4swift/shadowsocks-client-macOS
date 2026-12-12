#include "net/outbound.h"

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>
#include <unistd.h>

#define SS_MAX_ADDR_CANDIDATES 6
#define SS_DNS_CACHE_SIZE      64
#define SS_DNS_CACHE_TTL_MS    60000ULL

typedef struct {
    bool valid;
    char host[SS2022_MAX_DOMAIN_LEN + 1];
    uint64_t expires_ms;
    size_t count;
    struct sockaddr_storage addrs[SS_MAX_ADDR_CANDIDATES];
    socklen_t lens[SS_MAX_ADDR_CANDIDATES];
} dns_cache_entry_t;

static pthread_mutex_t g_dns_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static dns_cache_entry_t g_dns_cache[SS_DNS_CACHE_SIZE];
static size_t g_dns_cache_cursor = 0;

typedef struct {
    pthread_mutex_t mu;
    int refcnt;
    bool cancelled;
    int notify_wr;
    unsigned int phys_ifindex;
    char dns_direct[128];
    char host[SS2022_MAX_DOMAIN_LEN + 1];
    uint16_t port;
    int ncand;
    struct sockaddr_storage candidates[SS_MAX_ADDR_CANDIDATES];
    socklen_t candidate_lens[SS_MAX_ADDR_CANDIDATES];
} async_dns_job_t;

struct ss_upstream_tcp {
    ss_app_ctx_t *app;
    ss_route_action_t action;
    ss_addr_t target;

    int fd;
    ss_io_t io;
    ss_timer_t timer;
    int dns_pipe_rd;
    ss_io_t dns_io;
    async_dns_job_t *dns_job;
    bool connected;
    bool closing;
    bool counted_active;
    bool read_paused;
    int in_callback;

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

static void sockaddr_set_port(struct sockaddr_storage *ss, uint16_t port) {
    if (ss->ss_family == AF_INET) {
        ((struct sockaddr_in *)ss)->sin_port = htons(port);
    } else if (ss->ss_family == AF_INET6) {
        ((struct sockaddr_in6 *)ss)->sin6_port = htons(port);
    }
}

static int dns_cache_lookup(const char *host,
                            uint16_t port,
                            struct sockaddr_storage *out_addrs,
                            socklen_t *out_lens,
                            size_t max_out) {
    if (!host || host[0] == '\0' || max_out == 0) return 0;
    uint64_t now = ss_now_ms();
    int found = 0;
    pthread_mutex_lock(&g_dns_cache_mu);
    for (size_t i = 0; i < SS_DNS_CACHE_SIZE; i++) {
        dns_cache_entry_t *e = &g_dns_cache[i];
        if (e->valid && e->expires_ms > now && strcasecmp(e->host, host) == 0) {
            size_t n = (e->count < max_out) ? e->count : max_out;
            for (size_t j = 0; j < n; j++) {
                out_addrs[j] = e->addrs[j];
                out_lens[j] = e->lens[j];
                sockaddr_set_port(&out_addrs[j], port);
            }
            found = (int)n;
            break;
        }
    }
    pthread_mutex_unlock(&g_dns_cache_mu);
    return found;
}

static void dns_cache_store(const char *host,
                            const struct sockaddr_storage *addrs,
                            const socklen_t *lens,
                            size_t count) {
    if (!host || host[0] == '\0' || count == 0) return;
    if (count > SS_MAX_ADDR_CANDIDATES) count = SS_MAX_ADDR_CANDIDATES;
    uint64_t exp = ss_now_ms() + SS_DNS_CACHE_TTL_MS;
    pthread_mutex_lock(&g_dns_cache_mu);
    dns_cache_entry_t *slot = NULL;
    for (size_t i = 0; i < SS_DNS_CACHE_SIZE; i++) {
        if (g_dns_cache[i].valid && strcasecmp(g_dns_cache[i].host, host) == 0) {
            slot = &g_dns_cache[i];
            break;
        }
    }
    if (!slot) {
        slot = &g_dns_cache[g_dns_cache_cursor % SS_DNS_CACHE_SIZE];
        g_dns_cache_cursor = (g_dns_cache_cursor + 1) % SS_DNS_CACHE_SIZE;
    }
    slot->valid = true;
    snprintf(slot->host, sizeof(slot->host), "%s", host);
    slot->expires_ms = exp;
    slot->count = count;
    for (size_t i = 0; i < count; i++) {
        slot->addrs[i] = addrs[i];
        slot->lens[i] = lens[i];
        sockaddr_set_port(&slot->addrs[i], 0);
    }
    pthread_mutex_unlock(&g_dns_cache_mu);
}

void ss_outbound_clear_dns_cache(void) {
    pthread_mutex_lock(&g_dns_cache_mu);
    memset(g_dns_cache, 0, sizeof(g_dns_cache));
    g_dns_cache_cursor = 0;
    pthread_mutex_unlock(&g_dns_cache_mu);
}

/* Fast O(1) resolution: handles IP literals and 60s in-memory DNS cache without blocking. */
static int resolve_host_fast(const char *host,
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
    return dns_cache_lookup(host, port, out_addrs, out_lens, max_out);
}

static bool sockaddr_is_fakeip(const struct sockaddr *sa) {
    if (!sa || sa->sa_family != AF_INET) return false;
    uint32_t ip = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
    return (ip & 0xFFFE0000U) == 0xC6120000U; /* 198.18.0.0/15 */
}

static size_t dns_skip_name(const uint8_t *pkt, size_t pkt_len, size_t off) {
    size_t steps = 0;
    while (off < pkt_len && steps < 128) {
        uint8_t b = pkt[off];
        if (b == 0) {
            return off + 1;
        }
        if ((b & 0xC0) == 0xC0) {
            return (off + 2 <= pkt_len) ? (off + 2) : 0;
        }
        if ((b & 0xC0) != 0) {
            return 0;
        }
        off += 1U + (size_t)b;
        steps++;
    }
    return 0;
}

/* Direct UDP DNS A-record lookup bound to the physical egress NIC.
   In TUN mode, macOS system DNS points to 198.18.0.1 which mDNSResponder scopes to en0
   (and would hairpin or time out). Querying dns_direct over phys_ifindex resolves DIRECT
   domains directly without touching mDNSResponder or Fake-IP. */
static int resolve_host_via_direct_dns(const char *host,
                                       uint16_t port,
                                       unsigned int phys_ifindex,
                                       const char *dns_direct,
                                       struct sockaddr_storage *out_addrs,
                                       socklen_t *out_lens,
                                       size_t max_out) {
    if (!host || host[0] == '\0' || max_out == 0) return 0;

    ss_addr_t dns_addr;
    const char *dns_str = (dns_direct && dns_direct[0] != '\0') ? dns_direct : "223.5.5.5:53";
    if (ss_addr_parse_hostport(&dns_addr, dns_str, 53) != 0 || dns_addr.atyp == SS_ATYP_DOMAIN) {
        if (ss_addr_parse_hostport(&dns_addr, "223.5.5.5:53", 53) != 0) {
            return 0;
        }
    }
    struct sockaddr_storage dns_ss;
    socklen_t dns_ss_len = 0;
    if (ss_addr_to_sockaddr(&dns_addr, &dns_ss, &dns_ss_len) != 0) {
        return 0;
    }

    /* Build RFC 1035 DNS A query */
    uint8_t qbuf[512];
    uint16_t txid = 0;
    ss_crypto_random_bytes(&txid, sizeof(txid));
    if (txid == 0) txid = 0x5A22;
    memset(qbuf, 0, 12);
    ss_write_u16be(qbuf + 0, txid);
    ss_write_u16be(qbuf + 2, 0x0100); /* RD=1 */
    ss_write_u16be(qbuf + 4, 1);      /* QDCOUNT=1 */

    size_t pos = 12;
    const char *p = host;
    while (*p != '\0') {
        const char *dot = strchr(p, '.');
        size_t lab_len = dot ? (size_t)(dot - p) : strlen(p);
        if (lab_len == 0) {
            if (!dot) break;
            return 0;
        }
        if (lab_len > 63 || pos + 1 + lab_len + 5 > sizeof(qbuf)) {
            return 0;
        }
        qbuf[pos++] = (uint8_t)lab_len;
        memcpy(qbuf + pos, p, lab_len);
        pos += lab_len;
        if (!dot) break;
        p = dot + 1;
    }
    qbuf[pos++] = 0;               /* root label */
    ss_write_u16be(qbuf + pos, 1); /* QTYPE=A */
    pos += 2;
    ss_write_u16be(qbuf + pos, 1); /* QCLASS=IN */
    pos += 2;

    int fd = socket(dns_ss.ss_family, SOCK_DGRAM, 0);
    if (fd < 0) {
        return 0;
    }
    ss_set_cloexec(fd);
    ss_bind_socket_to_phys_if(fd, (const struct sockaddr *)&dns_ss, phys_ifindex);
    struct timeval tv;
    tv.tv_sec = 1;
    tv.tv_usec = 500000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    size_t count = 0;
    uint8_t rbuf[1500];
    for (int attempt = 0; attempt < 2 && count == 0; attempt++) {
        if (sendto(fd, qbuf, pos, 0, (const struct sockaddr *)&dns_ss, dns_ss_len) != (ssize_t)pos) {
            continue;
        }
        for (int reads = 0; reads < 4; reads++) {
            ssize_t n = recvfrom(fd, rbuf, sizeof(rbuf), 0, NULL, NULL);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n < 12) continue;
            if (ss_read_u16be(rbuf + 0) != txid) continue;
            if ((rbuf[2] & 0x80) == 0) continue; /* Not a response */

            uint8_t rcode = rbuf[3] & 0x0F;
            if (rcode == 3) {
                /* NXDOMAIN */
                close(fd);
                return -1;
            }
            uint16_t qdcount = ss_read_u16be(rbuf + 4);
            uint16_t ancount = ss_read_u16be(rbuf + 6);
            size_t off = 12;
            for (uint16_t q = 0; q < qdcount; q++) {
                off = dns_skip_name(rbuf, (size_t)n, off);
                if (off == 0 || off + 4 > (size_t)n) {
                    off = 0;
                    break;
                }
                off += 4;
            }
            if (off == 0) break;

            for (uint16_t a = 0; a < ancount && count < max_out; a++) {
                off = dns_skip_name(rbuf, (size_t)n, off);
                if (off == 0 || off + 10 > (size_t)n) break;
                uint16_t rtype = ss_read_u16be(rbuf + off + 0);
                uint16_t rclass = ss_read_u16be(rbuf + off + 2);
                uint16_t rdlen = ss_read_u16be(rbuf + off + 8);
                off += 10;
                if (off + rdlen > (size_t)n) break;
                if (rtype == 1 && rclass == 1 && rdlen == 4) {
                    struct sockaddr_in sin;
                    memset(&sin, 0, sizeof(sin));
                    sin.sin_len = sizeof(sin);
                    sin.sin_family = AF_INET;
                    sin.sin_port = htons(port);
                    memcpy(&sin.sin_addr, rbuf + off, 4);
                    if (!sockaddr_is_fakeip((const struct sockaddr *)&sin)) {
                        memcpy(&out_addrs[count], &sin, sizeof(sin));
                        out_lens[count] = sizeof(sin);
                        count++;
                    }
                }
                off += rdlen;
            }
            break;
        }
    }
    close(fd);
    if (count > 0) {
        dns_cache_store(host, out_addrs, out_lens, count);
        return (int)count;
    }
    return 0;
}

static int resolve_host_candidates(const char *host,
                                   uint16_t port,
                                   unsigned int phys_ifindex,
                                   const char *dns_direct,
                                   struct sockaddr_storage *out_addrs,
                                   socklen_t *out_lens,
                                   size_t max_out) {
    int fast = resolve_host_fast(host, port, out_addrs, out_lens, max_out);
    if (fast != 0) {
        return fast;
    }

    if (phys_ifindex > 0) {
        int direct = resolve_host_via_direct_dns(host, port, phys_ifindex, dns_direct,
                                                 out_addrs, out_lens, max_out);
        if (direct != 0) {
            return direct;
        }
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
        if (phys_ifindex > 0 && sockaddr_is_fakeip(ai->ai_addr)) {
            continue;
        }
        memcpy(&out_addrs[count], ai->ai_addr, ai->ai_addrlen);
        out_lens[count] = (socklen_t)ai->ai_addrlen;
        count++;
    }
    freeaddrinfo(res);
    if (count > 0) {
        dns_cache_store(host, out_addrs, out_lens, count);
        return (int)count;
    }
    return -1;
}

static void async_dns_job_unref(async_dns_job_t *job) {
    if (!job) return;
    pthread_mutex_lock(&job->mu);
    int left = --job->refcnt;
    pthread_mutex_unlock(&job->mu);
    if (left == 0) {
        pthread_mutex_destroy(&job->mu);
        free(job);
    }
}

static void *async_dns_worker(void *arg) {
    async_dns_job_t *job = (async_dns_job_t *)arg;
    int n = resolve_host_candidates(job->host, job->port,
                                    job->phys_ifindex, job->dns_direct,
                                    job->candidates, job->candidate_lens,
                                    SS_MAX_ADDR_CANDIDATES);
    pthread_mutex_lock(&job->mu);
    job->ncand = n;
    int wfd = job->notify_wr;
    job->notify_wr = -1;
    bool cancelled = job->cancelled;
    pthread_mutex_unlock(&job->mu);

    if (wfd >= 0) {
        if (!cancelled) {
            uint8_t b = 1;
            ssize_t unused = write(wfd, &b, 1);
            (void)unused;
        }
        close(wfd);
    }
    async_dns_job_unref(job);
    return NULL;
}

static void upstream_tcp_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events);
static int  upstream_tcp_try_next_candidate(ss_upstream_tcp_t *up);
static void upstream_tcp_timeout_cb(ss_loop_t *loop, ss_timer_t *t);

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

static void upstream_tcp_dns_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    (void)events;
    ss_upstream_tcp_t *up = (ss_upstream_tcp_t *)w->arg;
    if (!up || up->closing) {
        return;
    }
    ss_timer_stop(up->app->loop, &up->timer);
    if (up->dns_pipe_rd >= 0) {
        ss_io_stop(up->app->loop, &up->dns_io);
        close(up->dns_pipe_rd);
        up->dns_pipe_rd = -1;
    }
    async_dns_job_t *job = up->dns_job;
    up->dns_job = NULL;
    if (!job) {
        upstream_tcp_fail_or_close(up);
        return;
    }

    pthread_mutex_lock(&job->mu);
    int ncand = job->ncand;
    if (ncand > 0) {
        if (ncand > SS_MAX_ADDR_CANDIDATES) ncand = SS_MAX_ADDR_CANDIDATES;
        memcpy(up->candidates, job->candidates, (size_t)ncand * sizeof(up->candidates[0]));
        memcpy(up->candidate_lens, job->candidate_lens, (size_t)ncand * sizeof(up->candidate_lens[0]));
    }
    pthread_mutex_unlock(&job->mu);
    async_dns_job_unref(job);

    if (ncand <= 0) {
        char tstr[320];
        ss_addr_format(&up->target, tstr, sizeof(tstr));
        LOG_WARN("Async DNS resolution failed for TCP -> %s", tstr);
        upstream_tcp_fail_or_close(up);
        return;
    }
    up->candidate_count = (size_t)ncand;
    up->candidate_idx = 0;
    if (upstream_tcp_try_next_candidate(up) != 0) {
        upstream_tcp_fail_or_close(up);
    }
}

static int upstream_tcp_start_async_dns(ss_upstream_tcp_t *up, const char *host, uint16_t port) {
    int pfd[2];
    if (pipe(pfd) != 0) {
        return -1;
    }
    ss_set_cloexec(pfd[0]);
    ss_set_nonblocking(pfd[0]);
    ss_set_cloexec(pfd[1]);
    ss_set_nonblocking(pfd[1]);
#ifdef F_SETNOSIGPIPE
    fcntl(pfd[1], F_SETNOSIGPIPE, 1);
#endif

    async_dns_job_t *job = (async_dns_job_t *)calloc(1, sizeof(*job));
    if (!job) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    pthread_mutex_init(&job->mu, NULL);
    job->refcnt = 2;
    job->notify_wr = pfd[1];
    job->phys_ifindex = up->app->phys_ifindex;
    if (up->app->cfg && up->app->cfg->dns_direct[0] != '\0') {
        snprintf(job->dns_direct, sizeof(job->dns_direct), "%s", up->app->cfg->dns_direct);
    }
    job->ncand = -1;
    snprintf(job->host, sizeof(job->host), "%s", host);
    job->port = port;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t tid;
    int rc = pthread_create(&tid, &attr, async_dns_worker, job);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        close(pfd[0]);
        close(pfd[1]);
        pthread_mutex_destroy(&job->mu);
        free(job);
        return -1;
    }

    up->dns_pipe_rd = pfd[0];
    up->dns_job = job;
    ss_io_start(up->app->loop, &up->dns_io, up->dns_pipe_rd, SS_EV_READ, upstream_tcp_dns_cb, up);
    ss_timer_start(up->app->loop, &up->timer, 6000, false, upstream_tcp_timeout_cb, up);
    return 0;
}

static void upstream_tcp_timeout_cb(ss_loop_t *loop, ss_timer_t *t) {
    (void)loop;
    ss_upstream_tcp_t *up = (ss_upstream_tcp_t *)t->arg;
    if (!up || up->connected) {
        return;
    }
    if (up->dns_job != NULL) {
        char tstr[320];
        ss_addr_format(&up->target, tstr, sizeof(tstr));
        LOG_WARN("Async DNS timeout for TCP -> %s (phys_if=%u)", tstr, up->app->phys_ifindex);
        upstream_tcp_fail_or_close(up);
        return;
    }
    /* Connect attempt timed out; try next IPv6/IPv4 candidate if available */
    if (up->fd >= 0) {
        ss_io_stop(up->app->loop, &up->io);
        close(up->fd);
        up->fd = -1;
    }
    if (upstream_tcp_try_next_candidate(up) != 0) {
        char tstr[320];
        ss_addr_format(&up->target, tstr, sizeof(tstr));
        LOG_WARN("Upstream TCP connect timeout for %s (phys_if=%u)", tstr, up->app->phys_ifindex);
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

    uint32_t want = (up->read_paused ? 0 : SS_EV_READ) |
                    (ss_buf_readable(&up->wire_tx) > 0 ? SS_EV_WRITE : 0);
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
        int keepalive = 1;
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof(keepalive));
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
        int saved_err = errno;
        close(fd);
        if (up->app->phys_ifindex > 0 && up->app->on_route_error &&
            (saved_err == ENETUNREACH || saved_err == EHOSTUNREACH || saved_err == EADDRNOTAVAIL)) {
            up->app->on_route_error(up->app->on_route_error_ctx);
        }
        if (up->candidate_idx >= up->candidate_count) {
            char tstr[320], dstr[128] = {0};
            ss_addr_format(&up->target, tstr, sizeof(tstr));
            ss_addr_t daddr;
            if (ss_addr_from_sockaddr(&daddr, sa) == 0) {
                ss_addr_format(&daddr, dstr, sizeof(dstr));
            }
            LOG_WARN("Upstream TCP connect() failed [%s] %s -> %s (phys_if=%u): %s",
                     ss_route_action_name(up->action), tstr, dstr[0] ? dstr : "?",
                     up->app->phys_ifindex, strerror(saved_err));
        }
    }
    return -1;
}

static void upstream_tcp_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    ss_upstream_tcp_t *up = (ss_upstream_tcp_t *)w->arg;
    if (!up || up->closing) {
        return;
    }

    up->in_callback++;

    if (!up->connected) {
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(up->fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
            ss_timer_stop(up->app->loop, &up->timer);
            ss_io_stop(up->app->loop, &up->io);
            close(up->fd);
            up->fd = -1;
            if (upstream_tcp_try_next_candidate(up) != 0) {
                char tstr[320];
                ss_addr_format(&up->target, tstr, sizeof(tstr));
                LOG_WARN("Upstream TCP async connect failed for %s (phys_if=%u): %s",
                         tstr, up->app->phys_ifindex, strerror(err ? err : ECONNREFUSED));
                upstream_tcp_fail_or_close(up);
            }
            goto done;
        }
        ss_timer_stop(up->app->loop, &up->timer);
        up->connected = true;
        if (upstream_tcp_prepare_wire_on_connect(up) != 0) {
            upstream_tcp_fail_or_close(up);
            goto done;
        }
        if (upstream_tcp_flush_tx(up) != 0) {
            upstream_tcp_fail_or_close(up);
            goto done;
        }
        if (up->on_writable && !ss_upstream_tcp_is_congested(up)) {
            up->on_writable(up, up->cb_arg);
            if (up->closing) goto done;
        }
        if (!(events & SS_EV_READ)) {
            goto done;
        }
    }

    if (events & SS_EV_WRITE) {
        bool was_congested = ss_upstream_tcp_is_congested(up);
        if (upstream_tcp_flush_tx(up) != 0) {
            upstream_tcp_fail_or_close(up);
            goto done;
        }
        if (was_congested && !ss_upstream_tcp_is_congested(up) && up->on_writable) {
            up->on_writable(up, up->cb_arg);
            if (up->closing) goto done;
        }
    }

    if (events & (SS_EV_READ | SS_EV_EOF | SS_EV_ERROR)) {
        uint8_t rbuf[32768];
        bool saw_eof = false;
        while (!up->read_paused && !up->closing) {
            ssize_t n = recv(up->fd, rbuf, sizeof(rbuf), 0);
            if (n > 0) {
                up->app->bytes_rx += (uint64_t)n;
                if (up->action == SS_ACTION_PROXY) {
                    if (ss_buf_append(&up->wire_rx, rbuf, (size_t)n) != 0 ||
                        ss2022_tcp_decrypt_feed(&up->ss_stream, &up->wire_rx, &up->plain_rx) != 0) {
                        upstream_tcp_fail_or_close(up);
                        goto done;
                    }
                    if (ss_buf_readable(&up->plain_rx) > 0 && up->on_data) {
                        up->on_data(up, ss_buf_read_ptr(&up->plain_rx), ss_buf_readable(&up->plain_rx), up->cb_arg);
                        if (up->closing) goto done;
                        ss_buf_reset(&up->plain_rx);
                    }
                } else {
                    if (up->on_data) {
                        up->on_data(up, rbuf, (size_t)n, up->cb_arg);
                        if (up->closing) goto done;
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
                goto done;
            }
        }
        if (saw_eof && !up->closing) {
            upstream_tcp_fail_or_close(up);
            goto done;
        }
    }

done:
    up->in_callback--;
    if (up->in_callback == 0 && up->closing) {
        free(up);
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

    /* If target is a real IPv4 returned by direct DNS, match domain rules against its cached domain
       without replacing target (so DIRECT connects straight to the real IPv4 with zero extra DNS lookup). */
    ss_addr_t route_probe = target;
    if (target.atyp == SS_ATYP_IPV4 && app->real_ip_lookup) {
        char dom[SS2022_MAX_DOMAIN_LEN + 1];
        if (app->real_ip_lookup(target.u.ipv4, dom, sizeof(dom), app->fakeip_ctx)) {
            route_probe.atyp = SS_ATYP_DOMAIN;
            snprintf(route_probe.u.domain, sizeof(route_probe.u.domain), "%s", dom);
        }
    }

    ss_route_action_t act = ss_router_decide(app->router, &route_probe);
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
    up->dns_pipe_rd = -1;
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

    int ncand = 0;
    const char *async_host = NULL;
    uint16_t async_port = 0;

    if (act == SS_ACTION_PROXY) {
        const ss_node_t *node = ss_config_active_node(app->cfg);
        if (!node || ss2022_tcp_stream_init(&up->ss_stream, node) != 0) {
            ss_upstream_tcp_close(up);
            return NULL;
        }
        ncand = resolve_host_fast(node->server,
                                  node->server_port,
                                  up->candidates,
                                  up->candidate_lens,
                                  SS_MAX_ADDR_CANDIDATES);
        if (ncand == 0) {
            async_host = node->server;
            async_port = node->server_port;
        }
        LOG_DEBUG("PROXY TCP -> %s via [%s] (%s:%u)", tstr, node->name, node->server, node->server_port);
    } else {
        if (target.atyp == SS_ATYP_DOMAIN) {
            ncand = resolve_host_fast(target.u.domain,
                                      target.port,
                                      up->candidates,
                                      up->candidate_lens,
                                      SS_MAX_ADDR_CANDIDATES);
            if (ncand == 0) {
                async_host = target.u.domain;
                async_port = target.port;
            }
        } else {
            ncand = (ss_addr_to_sockaddr(&target, &up->candidates[0], &up->candidate_lens[0]) == 0) ? 1 : -1;
        }
        LOG_DEBUG("DIRECT TCP -> %s", tstr);
    }

    if (ncand < 0) {
        LOG_WARN("Address conversion failed for TCP -> %s", tstr);
        ss_upstream_tcp_close(up);
        return NULL;
    }

    up->counted_active = true;
    app->active_tcp_tunnels++;
    app->total_tcp_connections++;

    if (ncand == 0 && async_host) {
        if (upstream_tcp_start_async_dns(up, async_host, async_port) != 0) {
            ss_upstream_tcp_close(up);
            return NULL;
        }
        return up;
    }

    up->candidate_count = (size_t)ncand;
    up->candidate_idx = 0;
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

void ss_upstream_tcp_set_read_paused(ss_upstream_tcp_t *up, bool paused) {
    if (!up || up->closing || up->read_paused == paused) {
        return;
    }
    up->read_paused = paused;
    if (up->connected && up->fd >= 0) {
        uint32_t want = (up->read_paused ? 0 : SS_EV_READ) |
                        (ss_buf_readable(&up->wire_tx) > 0 ? SS_EV_WRITE : 0);
        ss_io_mod(up->app->loop, &up->io, want);
    }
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
    if (up->dns_pipe_rd >= 0) {
        ss_io_stop(up->app->loop, &up->dns_io);
        close(up->dns_pipe_rd);
        up->dns_pipe_rd = -1;
    }
    if (up->dns_job) {
        async_dns_job_t *job = up->dns_job;
        up->dns_job = NULL;
        pthread_mutex_lock(&job->mu);
        job->cancelled = true;
        pthread_mutex_unlock(&job->mu);
        async_dns_job_unref(job);
    }
    if (up->fd >= 0) {
        ss_io_stop(up->app->loop, &up->io);
        close(up->fd);
        up->fd = -1;
    }
    if (up->counted_active) {
        up->counted_active = false;
        if (up->app->active_tcp_tunnels > 0) {
            up->app->active_tcp_tunnels--;
        }
    }
    ss2022_tcp_stream_free(&up->ss_stream);
    ss_buf_free(&up->pending_plain_tx);
    ss_buf_free(&up->wire_tx);
    ss_buf_free(&up->wire_rx);
    ss_buf_free(&up->plain_rx);
    if (up->in_callback == 0) {
        free(up);
    }
}

/* ---------------- UDP Upstream ---------------- */

static void upstream_udp_proxy_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    ss_upstream_udp_t *up = (ss_upstream_udp_t *)w->arg;
    static _Thread_local uint8_t wire[65536];
    static _Thread_local uint8_t plain[65536];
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
    static _Thread_local uint8_t buf[65536];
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
        struct sockaddr_storage cands[SS_MAX_ADDR_CANDIDATES];
        socklen_t lens[SS_MAX_ADDR_CANDIDATES];
        int ncand = resolve_host_candidates(node->server, node->server_port,
                                            app->phys_ifindex,
                                            app->cfg ? app->cfg->dns_direct : NULL,
                                            cands, lens, SS_MAX_ADDR_CANDIDATES);
        for (int i = 0; i < ncand; i++) {
            int fd = socket(cands[i].ss_family, SOCK_DGRAM, 0);
            if (fd < 0) {
                continue;
            }
            ss_set_cloexec(fd);
            ss_set_nonblocking(fd);
            ss_bind_socket_to_phys_if(fd, (struct sockaddr *)&cands[i], app->phys_ifindex);
            if (connect(fd, (struct sockaddr *)&cands[i], lens[i]) == 0) {
                up->proxy_peer = cands[i];
                up->proxy_peer_len = lens[i];
                up->proxy_fd = fd;
                up->has_proxy_peer = true;
                ss_io_start(app->loop, &up->proxy_io, fd, SS_EV_READ, upstream_udp_proxy_io_cb, up);
                break;
            }
            close(fd);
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

    ss_addr_t route_probe = target;
    if (target.atyp == SS_ATYP_IPV4 && up->app->real_ip_lookup) {
        char dom[SS2022_MAX_DOMAIN_LEN + 1];
        if (up->app->real_ip_lookup(target.u.ipv4, dom, sizeof(dom), up->app->fakeip_ctx)) {
            route_probe.atyp = SS_ATYP_DOMAIN;
            snprintf(route_probe.u.domain, sizeof(route_probe.u.domain), "%s", dom);
        }
    }

    ss_route_action_t act = ss_router_decide(up->app->router, &route_probe);
    if (act == SS_ACTION_REJECT) {
        return -1;
    }

    if (act == SS_ACTION_PROXY) {
        if (up->proxy_fd < 0) return -1;
        static _Thread_local uint8_t wire[65536];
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
        if (resolve_host_candidates(target.u.domain, target.port,
                                    up->app->phys_ifindex,
                                    up->app->cfg ? up->app->cfg->dns_direct : NULL,
                                    cands, lens, 1) <= 0) {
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
