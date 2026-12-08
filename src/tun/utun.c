#include "tun/utun.h"
#include "macos/sysproxy.h"

#include <errno.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#define TUN_MTU             1400
#define TUN_TCP_MSS         1360
#define TUN_MAX_TCP_CONNS   512
#define TUN_MAX_UDP_FLOWS   256
#define TUN_DNS_PENDING_MAX 128

#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10

typedef struct tun_tcp_conn tun_tcp_conn_t;
typedef struct tun_udp_flow tun_udp_flow_t;

struct tun_tcp_conn {
    ss_utun_t *tun;
    bool in_use;
    bool closing;

    uint32_t client_ip;   /* network byte order */
    uint16_t client_port; /* host byte order */
    uint32_t dst_ip;      /* network byte order */
    uint16_t dst_port;    /* host byte order */

    bool syn_acked;
    bool got_peer_fin;
    bool upstream_eof;
    bool fin_sent;
    bool fin_acked;

    uint32_t iss;
    uint32_t snd_una;
    uint32_t snd_nxt;
    uint32_t rcv_nxt;
    uint16_t peer_wnd;

    uint64_t last_active_ms;
    uint64_t last_tx_ms;
    uint32_t rto_ms;

    ss_buf_t tx_buf; /* Unacknowledged + unsent bytes from upstream -> local kernel */
    ss_upstream_tcp_t *up_tcp;
};

typedef struct {
    bool in_use;
    uint16_t dst_port;
    uint32_t orig_dst_ip; /* NBO: maps reply port back to original Fake-IP (critical for QUIC/UDP!) */
} udp_port_map_t;

struct tun_udp_flow {
    ss_utun_t *tun;
    bool in_use;
    uint32_t client_ip;   /* NBO */
    uint16_t client_port; /* HBO */
    uint64_t last_active_ms;
    udp_port_map_t port_map[8];
    size_t port_map_cursor;
    ss_upstream_udp_t *up_udp;
};

typedef struct {
    bool in_use;
    bool from_local_sock; /* true = reply via dns_sock_fd, false = reply via utun IPv4 packet */
    uint16_t dns_id;
    struct sockaddr_in client_sin;
    uint32_t tun_src_ip;
    uint16_t tun_src_port;
    uint32_t tun_dst_ip;
    uint16_t tun_dst_port;
    uint64_t created_ms;
} dns_pending_t;

struct ss_utun {
    ss_app_ctx_t *app;
    ss_fakedns_t *fakedns;
    bool is_kernel_utun;
    char ifname[IF_NAMESIZE];
    char phys_ifname[IF_NAMESIZE];
    char phys_gw4[64];
    char bypassed_server_ip[64];
    bool bypassed_server_is_v6;

    int fd;
    ss_io_t io;
    ss_timer_t maint_timer;
    uint16_t next_ip_id;

    /* Direct UDP/53 listener on 198.18.0.1:53 for macOS mDNSResponder + upstream DNS forwarder */
    int dns_sock_fd;
    ss_io_t dns_sock_io;
    ss_upstream_udp_t *dns_upstream;
    ss_addr_t dns_direct_addr;
    dns_pending_t dns_pending[TUN_DNS_PENDING_MAX];

    tun_tcp_conn_t tcp_conns[TUN_MAX_TCP_CONNS];
    tun_udp_flow_t udp_flows[TUN_MAX_UDP_FLOWS];
};

static inline bool seq_le(uint32_t a, uint32_t b) { return (int32_t)(a - b) <= 0; }
static inline bool seq_gt(uint32_t a, uint32_t b) { return (int32_t)(a - b) > 0; }

static uint32_t csum_accumulate(uint32_t sum, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    size_t i = 0;
    for (; i + 1 < len; i += 2) {
        uint16_t w;
        memcpy(&w, p + i, 2);
        sum += w;
    }
    if (i < len) {
        uint8_t tail[2] = { p[i], 0 };
        uint16_t w;
        memcpy(&w, tail, 2);
        sum += w;
    }
    return sum;
}

static uint16_t csum_finish(uint32_t sum) {
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

uint16_t ss_ipv4_checksum(const void *data, size_t len) {
    return csum_finish(csum_accumulate(0, data, len));
}

uint16_t ss_l4_ipv4_checksum(uint32_t src_ip_nbo,
                             uint32_t dst_ip_nbo,
                             uint8_t proto,
                             const void *l4_data,
                             size_t l4_len) {
    uint8_t pseudo[12];
    memcpy(pseudo + 0, &src_ip_nbo, 4);
    memcpy(pseudo + 4, &dst_ip_nbo, 4);
    pseudo[8] = 0;
    pseudo[9] = proto;
    ss_write_u16be(pseudo + 10, (uint16_t)l4_len);

    uint32_t sum = csum_accumulate(0, pseudo, sizeof(pseudo));
    sum = csum_accumulate(sum, l4_data, l4_len);
    uint16_t res = csum_finish(sum);
    if (proto == IPPROTO_UDP && res == 0) {
        res = 0xFFFFU;
    }
    return res;
}

static int run_cmd_quiet(char *const argv[]) {
    pid_t pid = 0;
    if (posix_spawn(&pid, argv[0], NULL, NULL, argv, environ) != 0) {
        return -1;
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static void tun_write_ipv4_packet(ss_utun_t *tun,
                                  uint32_t src_ip_nbo,
                                  uint32_t dst_ip_nbo,
                                  uint8_t proto,
                                  const uint8_t *l4_pkt,
                                  size_t l4_len) {
    if (!tun || tun->fd < 0 || 4 + 20 + l4_len > 65535) {
        return;
    }
    uint8_t frame[65536];
    uint32_t af_be = htonl(AF_INET);
    memcpy(frame, &af_be, 4);

    uint8_t *ip = frame + 4;
    ip[0] = 0x45; /* IPv4, IHL = 5 (20 bytes) */
    ip[1] = 0x00;
    ss_write_u16be(ip + 2, (uint16_t)(20 + l4_len));
    ss_write_u16be(ip + 4, tun->next_ip_id++);
    ss_write_u16be(ip + 6, 0x4000); /* DF */
    ip[8] = 64;
    ip[9] = proto;
    ip[10] = 0;
    ip[11] = 0;
    memcpy(ip + 12, &src_ip_nbo, 4);
    memcpy(ip + 16, &dst_ip_nbo, 4);
    uint16_t ip_csum = ss_ipv4_checksum(ip, 20);
    memcpy(ip + 10, &ip_csum, 2);

    memcpy(ip + 20, l4_pkt, l4_len);
    ssize_t unused = write(tun->fd, frame, 4 + 20 + l4_len);
    (void)unused;
}

static void tun_send_udp_packet(ss_utun_t *tun,
                                uint32_t src_ip_nbo,
                                uint16_t src_port_hbo,
                                uint32_t dst_ip_nbo,
                                uint16_t dst_port_hbo,
                                const uint8_t *payload,
                                size_t payload_len) {
    if (8 + payload_len > 65500) return;
    uint8_t udp[65508];
    ss_write_u16be(udp + 0, src_port_hbo);
    ss_write_u16be(udp + 2, dst_port_hbo);
    ss_write_u16be(udp + 4, (uint16_t)(8 + payload_len));
    udp[6] = 0;
    udp[7] = 0;
    if (payload_len > 0 && payload) {
        memcpy(udp + 8, payload, payload_len);
    }
    uint16_t csum = ss_l4_ipv4_checksum(src_ip_nbo, dst_ip_nbo, IPPROTO_UDP, udp, 8 + payload_len);
    memcpy(udp + 6, &csum, 2);
    tun_write_ipv4_packet(tun, src_ip_nbo, dst_ip_nbo, IPPROTO_UDP, udp, 8 + payload_len);
}

/* ---------------- Userspace TCP Segment Emitter & State Machine ---------------- */

static uint16_t tun_tcp_advertised_wnd(const tun_tcp_conn_t *c) {
    if (!c || !c->up_tcp) return 65535;
    size_t q = ss_upstream_tcp_queued_bytes(c->up_tcp);
    if (q >= SS_UPSTREAM_HIGH_WATERMARK) {
        return 0;
    }
    size_t rem = SS_UPSTREAM_HIGH_WATERMARK - q;
    return (rem > 65535) ? 65535 : (uint16_t)rem;
}

static void tun_send_tcp_segment(ss_utun_t *tun,
                                 uint32_t src_ip_nbo,
                                 uint16_t src_port_hbo,
                                 uint32_t dst_ip_nbo,
                                 uint16_t dst_port_hbo,
                                 uint32_t seq,
                                 uint32_t ack,
                                 uint8_t flags,
                                 uint16_t wnd,
                                 bool include_mss_opt,
                                 const uint8_t *payload,
                                 size_t payload_len) {
    size_t opt_len = include_mss_opt ? 4 : 0;
    size_t hdr_len = 20 + opt_len;
    uint8_t tcp[24 + TUN_TCP_MSS + 64];
    if (hdr_len + payload_len > sizeof(tcp)) return;

    ss_write_u16be(tcp + 0, src_port_hbo);
    ss_write_u16be(tcp + 2, dst_port_hbo);
    ss_write_u32be(tcp + 4, seq);
    ss_write_u32be(tcp + 8, ack);
    tcp[12] = (uint8_t)((hdr_len / 4) << 4);
    tcp[13] = flags;
    ss_write_u16be(tcp + 14, wnd);
    tcp[16] = 0;
    tcp[17] = 0;
    tcp[18] = 0;
    tcp[19] = 0;
    if (include_mss_opt) {
        tcp[20] = 0x02; /* MSS option kind */
        tcp[21] = 0x04; /* MSS option len */
        ss_write_u16be(tcp + 22, TUN_TCP_MSS);
    }
    if (payload_len > 0 && payload) {
        memcpy(tcp + hdr_len, payload, payload_len);
    }
    uint16_t csum = ss_l4_ipv4_checksum(src_ip_nbo, dst_ip_nbo, IPPROTO_TCP, tcp, hdr_len + payload_len);
    memcpy(tcp + 16, &csum, 2);
    tun_write_ipv4_packet(tun, src_ip_nbo, dst_ip_nbo, IPPROTO_TCP, tcp, hdr_len + payload_len);
}

static void tun_tcp_conn_free(tun_tcp_conn_t *c) {
    if (!c || !c->in_use || c->closing) return;
    c->closing = true;
    if (c->up_tcp) {
        ss_upstream_tcp_t *up = c->up_tcp;
        c->up_tcp = NULL;
        ss_upstream_tcp_close(up);
    }
    ss_buf_free(&c->tx_buf);
    memset(c, 0, sizeof(*c));
}

static void tun_tcp_pump_tx(tun_tcp_conn_t *c) {
    if (!c || !c->in_use || c->closing || !c->syn_acked) {
        return;
    }
    uint16_t adv_wnd = tun_tcp_advertised_wnd(c);
    uint32_t peer_wnd = (c->peer_wnd > 0) ? c->peer_wnd : TUN_TCP_MSS;
    uint32_t inflight = c->snd_nxt - c->snd_una;
    if (c->fin_sent && inflight > 0) {
        inflight -= 1;
    }

    size_t total_queued = ss_buf_readable(&c->tx_buf);
    while (inflight < total_queued && inflight < peer_wnd) {
        size_t unsent = total_queued - inflight;
        size_t win_avail = peer_wnd - inflight;
        size_t seg_len = (unsent < win_avail) ? unsent : win_avail;
        if (seg_len > TUN_TCP_MSS) {
            seg_len = TUN_TCP_MSS;
        }
        const uint8_t *seg_ptr = ss_buf_read_ptr(&c->tx_buf) + inflight;
        tun_send_tcp_segment(c->tun,
                             c->dst_ip, c->dst_port,
                             c->client_ip, c->client_port,
                             c->snd_nxt, c->rcv_nxt,
                             TCP_ACK | TCP_PSH,
                             adv_wnd,
                             false,
                             seg_ptr, seg_len);
        c->snd_nxt += (uint32_t)seg_len;
        inflight += (uint32_t)seg_len;
        c->last_tx_ms = ss_now_ms();
    }

    if (c->upstream_eof && !c->fin_sent && ss_buf_readable(&c->tx_buf) == inflight) {
        tun_send_tcp_segment(c->tun,
                             c->dst_ip, c->dst_port,
                             c->client_ip, c->client_port,
                             c->snd_nxt, c->rcv_nxt,
                             TCP_FIN | TCP_ACK,
                             adv_wnd,
                             false,
                             NULL, 0);
        c->snd_nxt += 1;
        c->fin_sent = true;
        c->last_tx_ms = ss_now_ms();
    }
}

static void on_tun_upstream_tcp_data(ss_upstream_tcp_t *up, const uint8_t *data, size_t len, void *arg) {
    (void)up;
    tun_tcp_conn_t *c = (tun_tcp_conn_t *)arg;
    if (!c || !c->in_use || c->closing) return;
    c->last_active_ms = ss_now_ms();
    if (ss_buf_append(&c->tx_buf, data, len) != 0) {
        tun_send_tcp_segment(c->tun, c->dst_ip, c->dst_port, c->client_ip, c->client_port,
                             c->snd_nxt, c->rcv_nxt, TCP_RST | TCP_ACK, 0, false, NULL, 0);
        tun_tcp_conn_free(c);
        return;
    }
    tun_tcp_pump_tx(c);
}

static void on_tun_upstream_tcp_writable(ss_upstream_tcp_t *up, void *arg) {
    (void)up;
    tun_tcp_conn_t *c = (tun_tcp_conn_t *)arg;
    if (!c || !c->in_use || c->closing || !c->syn_acked) return;
    /* Send window update ACK so macOS kernel resumes transmitting after backpressure */
    tun_send_tcp_segment(c->tun,
                         c->dst_ip, c->dst_port,
                         c->client_ip, c->client_port,
                         c->snd_nxt, c->rcv_nxt,
                         TCP_ACK,
                         tun_tcp_advertised_wnd(c),
                         false,
                         NULL, 0);
}

static void on_tun_upstream_tcp_close(ss_upstream_tcp_t *up, void *arg) {
    (void)up;
    tun_tcp_conn_t *c = (tun_tcp_conn_t *)arg;
    if (!c || !c->in_use || c->closing) return;
    c->up_tcp = NULL;
    c->upstream_eof = true;
    if (!c->syn_acked) {
        tun_send_tcp_segment(c->tun, c->dst_ip, c->dst_port, c->client_ip, c->client_port,
                             c->snd_nxt, c->rcv_nxt, TCP_RST | TCP_ACK, 0, false, NULL, 0);
        tun_tcp_conn_free(c);
        return;
    }
    tun_tcp_pump_tx(c);
}

static tun_tcp_conn_t *find_tun_tcp_conn(ss_utun_t *tun,
                                         uint32_t src_ip, uint16_t src_port,
                                         uint32_t dst_ip, uint16_t dst_port) {
    for (size_t i = 0; i < TUN_MAX_TCP_CONNS; i++) {
        tun_tcp_conn_t *c = &tun->tcp_conns[i];
        if (c->in_use &&
            c->client_ip == src_ip && c->client_port == src_port &&
            c->dst_ip == dst_ip && c->dst_port == dst_port) {
            return c;
        }
    }
    return NULL;
}

static tun_tcp_conn_t *alloc_tun_tcp_conn(ss_utun_t *tun) {
    uint64_t oldest_ms = UINT64_MAX;
    tun_tcp_conn_t * victim = NULL;
    for (size_t i = 0; i < TUN_MAX_TCP_CONNS; i++) {
        if (!tun->tcp_conns[i].in_use) {
            return &tun->tcp_conns[i];
        }
        if (tun->tcp_conns[i].fin_sent && tun->tcp_conns[i].last_active_ms < oldest_ms) {
            oldest_ms = tun->tcp_conns[i].last_active_ms;
            victim = &tun->tcp_conns[i];
        }
    }
    if (victim) {
        tun_tcp_conn_free(victim);
        return victim;
    }
    return NULL;
}

static void handle_tun_tcp_packet(ss_utun_t *tun,
                                  uint32_t src_ip,
                                  uint32_t dst_ip,
                                  const uint8_t *tcp,
                                  size_t tcp_len) {
    if (tcp_len < 20) return;
    uint16_t src_port = ss_read_u16be(tcp + 0);
    uint16_t dst_port = ss_read_u16be(tcp + 2);
    uint32_t seq      = ss_read_u32be(tcp + 4);
    uint32_t ack      = ss_read_u32be(tcp + 8);
    size_t doff       = (size_t)(tcp[12] >> 4) * 4;
    uint8_t flags     = tcp[13];
    uint16_t wnd      = ss_read_u16be(tcp + 14);

    if (doff < 20 || doff > tcp_len) {
        return;
    }
    const uint8_t *payload = tcp + doff;
    size_t payload_len = tcp_len - doff;

    tun_tcp_conn_t *c = find_tun_tcp_conn(tun, src_ip, src_port, dst_ip, dst_port);

    if (flags & TCP_RST) {
        if (c) {
            tun_tcp_conn_free(c);
        }
        return;
    }

    /* New SYN handshake */
    if ((flags & TCP_SYN) && !(flags & TCP_ACK)) {
        if (c) {
            /* Duplicate SYN before SYN|ACK received */
            tun_send_tcp_segment(tun, dst_ip, dst_port, src_ip, src_port,
                                 c->iss, c->rcv_nxt, TCP_SYN | TCP_ACK, 65535, true, NULL, 0);
            return;
        }
        c = alloc_tun_tcp_conn(tun);
        if (!c) {
            tun_send_tcp_segment(tun, dst_ip, dst_port, src_ip, src_port,
                                 0, seq + 1, TCP_RST | TCP_ACK, 0, false, NULL, 0);
            return;
        }
        memset(c, 0, sizeof(*c));
        c->tun = tun;
        c->in_use = true;
        c->client_ip = src_ip;
        c->client_port = src_port;
        c->dst_ip = dst_ip;
        c->dst_port = dst_port;
        c->rcv_nxt = seq + 1;
        c->peer_wnd = (wnd > 0) ? wnd : 65535;
        ss_crypto_random_bytes(&c->iss, sizeof(c->iss));
        c->snd_una = c->iss;
        c->snd_nxt = c->iss + 1;
        c->rto_ms = 300;
        c->last_active_ms = ss_now_ms();
        c->last_tx_ms = c->last_active_ms;
        ss_buf_init(&c->tx_buf, 16384);

        ss_addr_t target;
        memset(&target, 0, sizeof(target));
        target.atyp = SS_ATYP_IPV4;
        target.u.ipv4.s_addr = dst_ip;
        target.port = dst_port;

        c->up_tcp = ss_upstream_tcp_open(tun->app,
                                         &target,
                                         NULL, 0,
                                         on_tun_upstream_tcp_data,
                                         on_tun_upstream_tcp_writable,
                                         on_tun_upstream_tcp_close,
                                         c);
        if (!c->up_tcp) {
            tun_send_tcp_segment(tun, dst_ip, dst_port, src_ip, src_port,
                                 0, seq + 1, TCP_RST | TCP_ACK, 0, false, NULL, 0);
            tun_tcp_conn_free(c);
            return;
        }

        tun_send_tcp_segment(tun, dst_ip, dst_port, src_ip, src_port,
                             c->iss, c->rcv_nxt, TCP_SYN | TCP_ACK, 65535, true, NULL, 0);
        return;
    }

    if (!c) {
        if (!(flags & TCP_RST)) {
            uint32_t rst_seq = (flags & TCP_ACK) ? ack : 0;
            tun_send_tcp_segment(tun, dst_ip, dst_port, src_ip, src_port,
                                 rst_seq, seq + (uint32_t)payload_len,
                                 TCP_RST | TCP_ACK, 0, false, NULL, 0);
        }
        return;
    }

    c->last_active_ms = ss_now_ms();
    c->peer_wnd = wnd;

    /* Process ACK */
    if (flags & TCP_ACK) {
        if (!c->syn_acked) {
            if (ack == c->iss + 1) {
                c->syn_acked = true;
                c->snd_una = ack;
                c->rto_ms = 300;
            } else {
                return;
            }
        } else if (seq_gt(ack, c->snd_una) && seq_le(ack, c->snd_nxt)) {
            uint32_t newly_acked = ack - c->snd_una;
            size_t avail_data = ss_buf_readable(&c->tx_buf);
            size_t data_acked = (newly_acked < avail_data) ? newly_acked : avail_data;
            if (data_acked > 0) {
                ss_buf_consume(&c->tx_buf, data_acked);
                c->snd_una += (uint32_t)data_acked;
                newly_acked -= (uint32_t)data_acked;
            }
            if (c->fin_sent && newly_acked == 1 && ack == c->snd_nxt) {
                c->fin_acked = true;
                c->snd_una = ack;
            }
            c->rto_ms = 300;
        }
    }

    bool need_ack = false;

    /* Process incoming payload (handling overlap / retransmission cleanly) */
    if (payload_len > 0 && c->syn_acked && !c->got_peer_fin) {
        uint32_t seg_end = seq + (uint32_t)payload_len;
        if (seq_le(seq, c->rcv_nxt) && seq_gt(seg_end, c->rcv_nxt)) {
            size_t skip = (size_t)(c->rcv_nxt - seq);
            const uint8_t *new_data = payload + skip;
            size_t new_len = payload_len - skip;
            if (c->up_tcp) {
                if (ss_upstream_tcp_send(c->up_tcp, new_data, new_len) != 0) {
                    tun_send_tcp_segment(tun, dst_ip, dst_port, src_ip, src_port,
                                         c->snd_nxt, c->rcv_nxt, TCP_RST | TCP_ACK, 0, false, NULL, 0);
                    tun_tcp_conn_free(c);
                    return;
                }
            }
            c->rcv_nxt += (uint32_t)new_len;
            need_ack = true;
        } else {
            /* Out-of-order or duplicate segment: re-send current cumulative ACK */
            need_ack = true;
        }
    }

    /* Process incoming FIN */
    if ((flags & TCP_FIN) && c->syn_acked) {
        uint32_t fin_seq = seq + (uint32_t)payload_len;
        if (fin_seq == c->rcv_nxt && !c->got_peer_fin) {
            c->got_peer_fin = true;
            c->rcv_nxt += 1;
            need_ack = true;
            if (!c->fin_sent && ss_buf_readable(&c->tx_buf) == 0) {
                /* Close upstream cleanly and send our FIN|ACK */
                if (c->up_tcp) {
                    ss_upstream_tcp_t *up = c->up_tcp;
                    c->up_tcp = NULL;
                    ss_upstream_tcp_close(up);
                }
                c->upstream_eof = true;
            }
        }
    }

    tun_tcp_pump_tx(c);
    if (c->closing || !c->in_use) {
        return;
    }

    if (need_ack) {
        tun_send_tcp_segment(tun,
                             dst_ip, dst_port,
                             src_ip, src_port,
                             c->snd_nxt, c->rcv_nxt,
                             TCP_ACK,
                             tun_tcp_advertised_wnd(c),
                             false,
                             NULL, 0);
    }

    if (c->got_peer_fin && c->fin_sent && c->fin_acked) {
        tun_tcp_conn_free(c);
    }
}

/* ---------------- Userspace UDP NAT & DNS Handler ---------------- */

static void tun_udp_flow_free(tun_udp_flow_t *f) {
    if (!f || !f->in_use) return;
    if (f->up_udp) {
        ss_upstream_udp_close(f->up_udp);
        f->up_udp = NULL;
    }
    memset(f, 0, sizeof(*f));
}

static void on_tun_upstream_udp_pkt(ss_upstream_udp_t *up,
                                    const ss_addr_t *src_addr,
                                    const uint8_t *payload,
                                    size_t len,
                                    void *arg) {
    (void)up;
    tun_udp_flow_t *f = (tun_udp_flow_t *)arg;
    if (!f || !f->in_use || !src_addr) return;
    f->last_active_ms = ss_now_ms();

    uint32_t reply_src_ip = (src_addr->atyp == SS_ATYP_IPV4) ? src_addr->u.ipv4.s_addr : 0;
    for (size_t i = 0; i < 8; i++) {
        if (f->port_map[i].in_use && f->port_map[i].dst_port == src_addr->port) {
            reply_src_ip = f->port_map[i].orig_dst_ip;
            break;
        }
    }
    if (reply_src_ip == 0) {
        return;
    }
    tun_send_udp_packet(f->tun,
                        reply_src_ip, src_addr->port,
                        f->client_ip, f->client_port,
                        payload, len);
}

static tun_udp_flow_t *get_or_create_udp_flow(ss_utun_t *tun, uint32_t src_ip, uint16_t src_port) {
    uint64_t oldest = UINT64_MAX;
    tun_udp_flow_t *slot = NULL;
    for (size_t i = 0; i < TUN_MAX_UDP_FLOWS; i++) {
        tun_udp_flow_t *f = &tun->udp_flows[i];
        if (f->in_use && f->client_ip == src_ip && f->client_port == src_port) {
            return f;
        }
        if (!f->in_use && !slot) {
            slot = f;
        }
    }
    if (!slot) {
        for (size_t i = 0; i < TUN_MAX_UDP_FLOWS; i++) {
            if (tun->udp_flows[i].last_active_ms < oldest) {
                oldest = tun->udp_flows[i].last_active_ms;
                slot = &tun->udp_flows[i];
            }
        }
        if (slot) tun_udp_flow_free(slot);
    }
    if (!slot) return NULL;
    memset(slot, 0, sizeof(*slot));
    slot->tun = tun;
    slot->up_udp = ss_upstream_udp_open(tun->app, on_tun_upstream_udp_pkt, slot);
    if (!slot->up_udp) {
        return NULL;
    }
    slot->in_use = true;
    slot->client_ip = src_ip;
    slot->client_port = src_port;
    slot->last_active_ms = ss_now_ms();
    return slot;
}

static void forward_dns_query_upstream(ss_utun_t *tun,
                                       bool from_local_sock,
                                       const struct sockaddr_in *client_sin,
                                       uint32_t tun_src_ip, uint16_t tun_src_port,
                                       uint32_t tun_dst_ip, uint16_t tun_dst_port,
                                       const uint8_t *query, size_t query_len) {
    if (!tun->dns_upstream || query_len < 12) return;
    uint16_t qid = ss_read_u16be(query);
    uint64_t now = ss_now_ms();

    dns_pending_t *slot = NULL;
    for (size_t i = 0; i < TUN_DNS_PENDING_MAX; i++) {
        if (!tun->dns_pending[i].in_use || (now - tun->dns_pending[i].created_ms > 5000)) {
            slot = &tun->dns_pending[i];
            break;
        }
    }
    if (!slot) slot = &tun->dns_pending[0];

    memset(slot, 0, sizeof(*slot));
    slot->in_use = true;
    slot->from_local_sock = from_local_sock;
    slot->dns_id = qid;
    if (from_local_sock && client_sin) {
        slot->client_sin = *client_sin;
    }
    slot->tun_src_ip = tun_src_ip;
    slot->tun_src_port = tun_src_port;
    slot->tun_dst_ip = tun_dst_ip;
    slot->tun_dst_port = tun_dst_port;
    slot->created_ms = now;

    ss_upstream_udp_send(tun->dns_upstream, &tun->dns_direct_addr, query, query_len);
}

static void on_dns_upstream_reply(ss_upstream_udp_t *up,
                                  const ss_addr_t *src_addr,
                                  const uint8_t *payload,
                                  size_t len,
                                  void *arg) {
    (void)up;
    (void)src_addr;
    ss_utun_t *tun = (ss_utun_t *)arg;
    if (!tun || len < 12) return;
    uint16_t qid = ss_read_u16be(payload);

    for (size_t i = 0; i < TUN_DNS_PENDING_MAX; i++) {
        dns_pending_t *p = &tun->dns_pending[i];
        if (p->in_use && p->dns_id == qid) {
            p->in_use = false;
            if (p->from_local_sock && tun->dns_sock_fd >= 0) {
                sendto(tun->dns_sock_fd, payload, len, 0,
                       (struct sockaddr *)&p->client_sin, sizeof(p->client_sin));
            } else {
                tun_send_udp_packet(tun,
                                    p->tun_dst_ip, p->tun_dst_port,
                                    p->tun_src_ip, p->tun_src_port,
                                    payload, len);
            }
            break;
        }
    }
}

static void handle_tun_udp_packet(ss_utun_t *tun,
                                  uint32_t src_ip,
                                  uint32_t dst_ip,
                                  const uint8_t *udp,
                                  size_t udp_len) {
    if (udp_len < 8) return;
    uint16_t src_port = ss_read_u16be(udp + 0);
    uint16_t dst_port = ss_read_u16be(udp + 2);
    uint16_t decl_len = ss_read_u16be(udp + 4);
    if (decl_len < 8 || decl_len > udp_len) {
        return;
    }
    const uint8_t *payload = udp + 8;
    size_t payload_len = decl_len - 8;

    /* Intercept DNS UDP/53 queries (e.g. apps querying 8.8.8.8:53 or 198.18.0.1:53 over utun) */
    if (dst_port == 53) {
        uint8_t resp[1500];
        ssize_t rlen = ss_fakedns_handle_query(tun->fakedns, payload, payload_len, resp, sizeof(resp));
        if (rlen > 0) {
            tun_send_udp_packet(tun, dst_ip, dst_port, src_ip, src_port, resp, (size_t)rlen);
            return;
        }
        if (rlen == 0) {
            forward_dns_query_upstream(tun, false, NULL, src_ip, src_port, dst_ip, dst_port, payload, payload_len);
        }
        return;
    }

    tun_udp_flow_t *flow = get_or_create_udp_flow(tun, src_ip, src_port);
    if (!flow) return;
    flow->last_active_ms = ss_now_ms();

    /* Record port -> orig_dst_ip mapping so QUIC/UDP replies from remote real IP rewrite source back to Fake-IP */
    bool updated = false;
    for (size_t i = 0; i < 8; i++) {
        if (flow->port_map[i].in_use && flow->port_map[i].dst_port == dst_port) {
            flow->port_map[i].orig_dst_ip = dst_ip;
            updated = true;
            break;
        }
    }
    if (!updated) {
        size_t idx = flow->port_map_cursor++ % 8;
        flow->port_map[idx].in_use = true;
        flow->port_map[idx].dst_port = dst_port;
        flow->port_map[idx].orig_dst_ip = dst_ip;
    }

    ss_addr_t target;
    memset(&target, 0, sizeof(target));
    target.atyp = SS_ATYP_IPV4;
    target.u.ipv4.s_addr = dst_ip;
    target.port = dst_port;

    ss_upstream_udp_send(flow->up_udp, &target, payload, payload_len);
}

static void utun_read_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    ss_utun_t *tun = (ss_utun_t *)w->arg;
    uint8_t frame[65536];

    while (1) {
        ssize_t n = read(tun->fd, frame, sizeof(frame));
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        if (n < 24) continue; /* 4B AF header + 20B min IPv4 header */

        uint32_t af_be;
        memcpy(&af_be, frame, 4);
        if (ntohl(af_be) != AF_INET) {
            continue;
        }

        const uint8_t *ip = frame + 4;
        size_t ip_avail = (size_t)n - 4;
        if ((ip[0] >> 4) != 4) continue;
        size_t ihl = (size_t)(ip[0] & 0x0F) * 4;
        uint16_t tot_len = ss_read_u16be(ip + 2);
        if (ihl < 20 || tot_len < ihl || tot_len > ip_avail) {
            continue;
        }
        /* Drop fragmented IPv4 frames if MF or frag_offset != 0 */
        uint16_t frag = ss_read_u16be(ip + 6);
        if ((frag & 0x3FFF) != 0) {
            continue;
        }

        uint8_t proto = ip[9];
        uint32_t src_ip, dst_ip;
        memcpy(&src_ip, ip + 12, 4);
        memcpy(&dst_ip, ip + 16, 4);

        const uint8_t *l4 = ip + ihl;
        size_t l4_len = tot_len - ihl;

        if (proto == IPPROTO_TCP) {
            handle_tun_tcp_packet(tun, src_ip, dst_ip, l4, l4_len);
        } else if (proto == IPPROTO_UDP) {
            handle_tun_udp_packet(tun, src_ip, dst_ip, l4, l4_len);
        }
    }
}

static void local_dns_sock_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    ss_utun_t *tun = (ss_utun_t *)w->arg;
    uint8_t qbuf[2048];
    uint8_t rbuf[2048];

    while (1) {
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(tun->dns_sock_fd, qbuf, sizeof(qbuf), 0, (struct sockaddr *)&from, &flen);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        ssize_t rlen = ss_fakedns_handle_query(tun->fakedns, qbuf, (size_t)n, rbuf, sizeof(rbuf));
        if (rlen > 0) {
            sendto(tun->dns_sock_fd, rbuf, (size_t)rlen, 0, (struct sockaddr *)&from, flen);
        } else if (rlen == 0) {
            forward_dns_query_upstream(tun, true, &from, 0, 0, 0, 0, qbuf, (size_t)n);
        }
    }
}

static void utun_maint_timer_cb(ss_loop_t *loop, ss_timer_t *t) {
    (void)loop;
    ss_utun_t *tun = (ss_utun_t *)t->arg;
    uint64_t now = ss_now_ms();

    for (size_t i = 0; i < TUN_MAX_TCP_CONNS; i++) {
        tun_tcp_conn_t *c = &tun->tcp_conns[i];
        if (!c->in_use) continue;

        /* Idle or half-closed timeout */
        uint64_t max_idle = (c->fin_sent || c->got_peer_fin || !c->syn_acked) ? 10000ULL : 300000ULL;
        if (now - c->last_active_ms > max_idle) {
            tun_tcp_conn_free(c);
            continue;
        }

        /* Retransmission of unacknowledged SYN|ACK, data, or FIN */
        if (c->snd_una != c->snd_nxt && (now - c->last_tx_ms >= c->rto_ms)) {
            if (!c->syn_acked) {
                tun_send_tcp_segment(tun, c->dst_ip, c->dst_port, c->client_ip, c->client_port,
                                     c->iss, c->rcv_nxt, TCP_SYN | TCP_ACK, 65535, true, NULL, 0);
            } else if (ss_buf_readable(&c->tx_buf) > 0) {
                size_t rlen = ss_buf_readable(&c->tx_buf);
                if (rlen > TUN_TCP_MSS) rlen = TUN_TCP_MSS;
                tun_send_tcp_segment(tun, c->dst_ip, c->dst_port, c->client_ip, c->client_port,
                                     c->snd_una, c->rcv_nxt, TCP_ACK | TCP_PSH,
                                     tun_tcp_advertised_wnd(c), false,
                                     ss_buf_read_ptr(&c->tx_buf), rlen);
            } else if (c->fin_sent && !c->fin_acked) {
                tun_send_tcp_segment(tun, c->dst_ip, c->dst_port, c->client_ip, c->client_port,
                                     c->snd_una, c->rcv_nxt, TCP_FIN | TCP_ACK,
                                     tun_tcp_advertised_wnd(c), false, NULL, 0);
            }
            c->last_tx_ms = now;
            if (c->rto_ms < 2400) c->rto_ms *= 2;
        }
    }

    for (size_t i = 0; i < TUN_MAX_UDP_FLOWS; i++) {
        tun_udp_flow_t *f = &tun->udp_flows[i];
        if (f->in_use && (now - f->last_active_ms > 60000ULL)) {
            tun_udp_flow_free(f);
        }
    }
}

static ss_utun_t *utun_init_common(ss_app_ctx_t *app, ss_fakedns_t *fakedns, int fd, bool is_kernel) {
    ss_utun_t *tun = (ss_utun_t *)calloc(1, sizeof(*tun));
    if (!tun) return NULL;
    tun->app = app;
    tun->fakedns = fakedns;
    tun->is_kernel_utun = is_kernel;
    tun->fd = fd;
    tun->dns_sock_fd = -1;
    tun->next_ip_id = 1;

    app->fakeip_lookup = ss_fakedns_lookup_ip;
    app->fakeip_ctx = fakedns;

    if (ss_addr_parse_hostport(&tun->dns_direct_addr, app->cfg->dns_direct, 53) != 0) {
        ss_addr_parse_hostport(&tun->dns_direct_addr, "223.5.5.5:53", 53);
    }
    tun->dns_upstream = ss_upstream_udp_open(app, on_dns_upstream_reply, tun);

    ss_set_cloexec(fd);
    ss_set_nonblocking(fd);
    ss_io_start(app->loop, &tun->io, fd, SS_EV_READ, utun_read_cb, tun);
    ss_timer_start(app->loop, &tun->maint_timer, 200, true, utun_maint_timer_cb, tun);
    return tun;
}

ss_utun_t *ss_utun_attach_fd(ss_app_ctx_t *app, ss_fakedns_t *fakedns, int packet_fd) {
    if (!app || !fakedns || packet_fd < 0) return NULL;
    ss_utun_t *tun = utun_init_common(app, fakedns, packet_fd, false);
    if (tun) {
        snprintf(tun->ifname, sizeof(tun->ifname), "utun-mock");
    }
    return tun;
}

ss_utun_t *ss_utun_start(ss_app_ctx_t *app, ss_fakedns_t *fakedns, char *err, size_t err_len) {
    if (!app || !fakedns) return NULL;
    if (getuid() != 0) {
        if (err) snprintf(err, err_len, "TUN mode requires root privileges (run with sudo)");
        return NULL;
    }

    /* 1) Detect physical egress interface & gateway BEFORE modifying routing table */
    char phys_if[IF_NAMESIZE] = {0};
    char gw4[64] = {0}, gw6[64] = {0};
    unsigned int phys_idx = 0;
    if (ss_macos_get_primary_egress(phys_if, sizeof(phys_if), &phys_idx, gw4, sizeof(gw4), gw6, sizeof(gw6)) != 0) {
        if (err) snprintf(err, err_len, "failed to detect primary physical network interface");
        return NULL;
    }

    /* 2) Open kernel utun control socket */
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) {
        if (err) snprintf(err, err_len, "socket(PF_SYSTEM, SYSPROTO_CONTROL) failed: %s", strerror(errno));
        return NULL;
    }

    struct ctl_info info;
    memset(&info, 0, sizeof(info));
    snprintf(info.ctl_name, sizeof(info.ctl_name), "%s", UTUN_CONTROL_NAME);
    if (ioctl(fd, CTLIOCGINFO, &info) < 0) {
        if (err) snprintf(err, err_len, "ioctl(CTLIOCGINFO, utun) failed: %s", strerror(errno));
        close(fd);
        return NULL;
    }

    struct sockaddr_ctl sc;
    memset(&sc, 0, sizeof(sc));
    sc.sc_id = info.ctl_id;
    sc.sc_len = sizeof(sc);
    sc.sc_family = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_unit = 0; /* Auto-pick available utunN */

    if (connect(fd, (struct sockaddr *)&sc, sizeof(sc)) < 0) {
        if (err) snprintf(err, err_len, "connect(utun) failed: %s", strerror(errno));
        close(fd);
        return NULL;
    }

    char utun_name[IF_NAMESIZE] = {0};
    socklen_t utun_name_len = sizeof(utun_name);
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, utun_name, &utun_name_len) < 0) {
        if (err) snprintf(err, err_len, "getsockopt(UTUN_OPT_IFNAME) failed: %s", strerror(errno));
        close(fd);
        return NULL;
    }

    /* 3) Configure utunN IPv4 198.18.0.1/15 & MTU 1400 */
    char *ifc_argv[] = {"/sbin/ifconfig", utun_name, "inet", SS_FAKEIP_GATEWAY_STR, SS_FAKEIP_GATEWAY_STR,
                        "netmask", "255.254.0.0", "mtu", "1400", "up", NULL};
    if (run_cmd_quiet(ifc_argv) != 0) {
        if (err) snprintf(err, err_len, "ifconfig %s failed", utun_name);
        close(fd);
        return NULL;
    }

    app->phys_ifindex = phys_idx;
    ss_utun_t *tun = utun_init_common(app, fakedns, fd, true);
    if (!tun) {
        close(fd);
        return NULL;
    }
    snprintf(tun->ifname, sizeof(tun->ifname), "%s", utun_name);
    snprintf(tun->phys_ifname, sizeof(tun->phys_ifname), "%s", phys_if);
    snprintf(tun->phys_gw4, sizeof(tun->phys_gw4), "%s", gw4);

    /* 4) Bind direct UDP/53 Fake-IP responder on 198.18.0.1:53 for macOS mDNSResponder */
    int dfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (dfd >= 0) {
        ss_set_cloexec(dfd);
        ss_set_nonblocking(dfd);
        int one = 1;
        setsockopt(dfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in dsin;
        memset(&dsin, 0, sizeof(dsin));
        dsin.sin_len = sizeof(dsin);
        dsin.sin_family = AF_INET;
        dsin.sin_port = htons(53);
        inet_pton(AF_INET, SS_FAKEIP_GATEWAY_STR, &dsin.sin_addr);
        if (bind(dfd, (struct sockaddr *)&dsin, sizeof(dsin)) == 0) {
            tun->dns_sock_fd = dfd;
            ss_io_start(app->loop, &tun->dns_sock_io, dfd, SS_EV_READ, local_dns_sock_cb, tun);
        } else {
            LOG_WARN("Could not bind 198.18.0.1:53 (%s); utun inline DNS capture remains active", strerror(errno));
            close(dfd);
        }
    }

    /* 5) Add explicit host route bypass for remote Shadowsocks server IPv4 via physical gateway */
    if (app->router->has_resolved_server_v4 && gw4[0] != '\0') {
        uint32_t srv_h = ntohl(app->router->resolved_server_v4.s_addr);
        if ((srv_h >> 24) != 127) {
            inet_ntop(AF_INET, &app->router->resolved_server_v4,
                      tun->bypassed_server_ip, sizeof(tun->bypassed_server_ip));
            tun->bypassed_server_is_v6 = false;
            char *r_srv[] = {"/sbin/route", "-n", "add", "-host", tun->bypassed_server_ip, gw4, NULL};
            run_cmd_quiet(r_srv);
        }
    }

    /* 6) Add Fake-IP subnet & split default IPv4 routes (0.0.0.0/1 and 128.0.0.0/1) into utunN */
    char *r_fake[] = {"/sbin/route", "-n", "add", "-net", "198.18.0.0/15", "-interface", utun_name, NULL};
    char *r_def1[] = {"/sbin/route", "-n", "add", "-net", "0.0.0.0/1", "-interface", utun_name, NULL};
    char *r_def2[] = {"/sbin/route", "-n", "add", "-net", "128.0.0.0/1", "-interface", utun_name, NULL};
    run_cmd_quiet(r_fake);
    run_cmd_quiet(r_def1);
    run_cmd_quiet(r_def2);

    /* 7) Point macOS DNS to 198.18.0.1 (backed up via macos_proxy_backup.json) */
    ss_sysproxy_set_tun_dns(app->cfg, SS_FAKEIP_GATEWAY_STR);

    LOG_INFO("Transparent TUN active on %s (198.18.0.1/15, Fake-IP DNS=198.18.0.1:53, egress=%s idx=%u gw=%s)",
             utun_name, phys_if, phys_idx, gw4[0] ? gw4 : "direct");
    return tun;
}

const char *ss_utun_ifname(const ss_utun_t *tun) {
    return tun ? tun->ifname : "";
}

void ss_utun_stop(ss_utun_t *tun) {
    if (!tun) return;

    if (tun->is_kernel_utun) {
        char *r_def1[] = {"/sbin/route", "-n", "delete", "-net", "0.0.0.0/1", "-interface", tun->ifname, NULL};
        char *r_def2[] = {"/sbin/route", "-n", "delete", "-net", "128.0.0.0/1", "-interface", tun->ifname, NULL};
        char *r_fake[] = {"/sbin/route", "-n", "delete", "-net", "198.18.0.0/15", "-interface", tun->ifname, NULL};
        run_cmd_quiet(r_def1);
        run_cmd_quiet(r_def2);
        run_cmd_quiet(r_fake);

        if (tun->bypassed_server_ip[0] != '\0' && !tun->bypassed_server_is_v6 && tun->phys_gw4[0] != '\0') {
            char *r_srv[] = {"/sbin/route", "-n", "delete", "-host", tun->bypassed_server_ip, tun->phys_gw4, NULL};
            run_cmd_quiet(r_srv);
        }

        ss_sysproxy_restore(tun->app->cfg, false, true);
        tun->app->phys_ifindex = 0;
    }

    for (size_t i = 0; i < TUN_MAX_TCP_CONNS; i++) {
        if (tun->tcp_conns[i].in_use) {
            tun_tcp_conn_free(&tun->tcp_conns[i]);
        }
    }
    for (size_t i = 0; i < TUN_MAX_UDP_FLOWS; i++) {
        if (tun->udp_flows[i].in_use) {
            tun_udp_flow_free(&tun->udp_flows[i]);
        }
    }

    if (tun->dns_upstream) {
        ss_upstream_udp_close(tun->dns_upstream);
        tun->dns_upstream = NULL;
    }
    if (tun->dns_sock_fd >= 0) {
        ss_io_stop(tun->app->loop, &tun->dns_sock_io);
        close(tun->dns_sock_fd);
        tun->dns_sock_fd = -1;
    }

    ss_timer_stop(tun->app->loop, &tun->maint_timer);
    if (tun->fd >= 0) {
        ss_io_stop(tun->app->loop, &tun->io);
        close(tun->fd);
        tun->fd = -1;
    }
    tun->app->fakeip_lookup = NULL;
    tun->app->fakeip_ctx = NULL;
    free(tun);
}
