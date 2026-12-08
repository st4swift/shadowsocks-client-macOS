#include "crypto/crypto_2022.h"
#include "event/loop.h"

#include <errno.h>
#include <getopt.h>
#include <netdb.h>
#include <signal.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

/* Self-contained C11 Shadowsocks 2022 (SIP022 + SIP023) dual-stack IPv4/IPv6 test server
   with optional built-in HTTP & UDP echo upstreams and --mock-upstream redirection so full
   end-to-end ATYP=0x03 domain tests run 100% locally without external internet dependency. */

typedef struct {
    ss_loop_t *loop;
    ss_node_t node;

    int tcp_listen_fd;
    ss_io_t tcp_listen_io;

    int udp_listen_fd;
    ss_io_t udp_listen_io;
    uint64_t srv_udp_session_id;
    uint64_t srv_udp_pkt_id;
    uint8_t srv_udp_subkey[32];

    /* Optional built-in local target HTTP server & UDP echo server for E2E tests */
    int mock_http_fd;
    ss_io_t mock_http_io;
    uint16_t mock_http_port;

    int mock_udp_fd;
    ss_io_t mock_udp_io;
    uint16_t mock_udp_port;

    bool redirect_all_to_mock;
} test_srv_t;

typedef enum {
    SRV_RX_WAIT_FIXED = 0,
    SRV_RX_WAIT_VAR_HDR,
    SRV_RX_WAIT_CHUNK_LEN,
    SRV_RX_WAIT_CHUNK_DATA,
} srv_rx_state_t;

typedef struct {
    test_srv_t *srv;
    int cfd;
    ss_io_t cio;
    int ufd;
    ss_io_t uio;
    bool u_connected;
    bool resp_hdr_sent;
    bool closing;

    uint8_t req_salt[32];
    uint8_t resp_salt[32];
    ss_aead_ctx_t rx_aead;
    ss_aead_ctx_t tx_aead;
    srv_rx_state_t rx_state;
    uint16_t var_hdr_len;
    uint16_t chunk_len;

    ss_addr_t target;
    ss_buf_t c_rx;
    ss_buf_t c_tx;
    ss_buf_t u_tx;
} srv_tcp_sess_t;

static void srv_sess_close(srv_tcp_sess_t *s) {
    if (!s || s->closing) return;
    s->closing = true;
    if (s->cfd >= 0) {
        ss_io_stop(s->srv->loop, &s->cio);
        close(s->cfd);
        s->cfd = -1;
    }
    if (s->ufd >= 0) {
        ss_io_stop(s->srv->loop, &s->uio);
        close(s->ufd);
        s->ufd = -1;
    }
    ss_aead_ctx_free(&s->rx_aead);
    ss_aead_ctx_free(&s->tx_aead);
    ss_buf_free(&s->c_rx);
    ss_buf_free(&s->c_tx);
    ss_buf_free(&s->u_tx);
    free(s);
}

static int srv_flush_buf(ss_loop_t *loop, int fd, ss_io_t *io, ss_buf_t *b) {
    while (ss_buf_readable(b) > 0) {
        ssize_t n = send(fd, ss_buf_read_ptr(b), ss_buf_readable(b), 0);
        if (n > 0) {
            ss_buf_consume(b, (size_t)n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            return -1;
        }
    }
    ss_io_mod(loop, io, SS_EV_READ | (ss_buf_readable(b) > 0 ? SS_EV_WRITE : 0));
    return 0;
}

static int srv_pack_response_data(srv_tcp_sess_t *s, const uint8_t *data, size_t len) {
    if (len == 0) return 0;
    const ss_node_t *node = &s->srv->node;
    const uint8_t *final_upsk = node->psks[node->psk_count - 1];

    size_t off = 0;
    if (!s->resp_hdr_sent) {
        ss_crypto_random_bytes(s->resp_salt, node->salt_len);
        uint8_t subkey[32];
        ss2022_derive_session_subkey(final_upsk, node->key_len, s->resp_salt, node->salt_len, subkey);
        if (ss_aead_ctx_init(&s->tx_aead, node->cipher, subkey, node->key_len, true) != 0) {
            return -1;
        }
        sodium_memzero(subkey, sizeof(subkey));

        size_t first = (len > SS2022_MAX_CHUNK_LEN) ? SS2022_MAX_CHUNK_LEN : len;
        size_t hdr_plain_len = 1 + 8 + node->salt_len + 2;
        uint8_t hdr_plain[64];
        hdr_plain[0] = 0x01; /* HeaderTypeServerStream */
        ss_write_u64be(hdr_plain + 1, ss_epoch_sec());
        memcpy(hdr_plain + 9, s->req_salt, node->salt_len);
        ss_write_u16be(hdr_plain + 9 + node->salt_len, (uint16_t)first);

        uint8_t hdr_enc[64 + SS2022_AEAD_TAG_LEN];
        if (ss_aead_encrypt_next(&s->tx_aead, hdr_plain, hdr_plain_len, hdr_enc) != 0) {
            return -1;
        }

        ss_buf_ensure(&s->c_tx, node->salt_len + hdr_plain_len + SS2022_AEAD_TAG_LEN + first + SS2022_AEAD_TAG_LEN);
        ss_buf_append(&s->c_tx, s->resp_salt, node->salt_len);
        ss_buf_append(&s->c_tx, hdr_enc, hdr_plain_len + SS2022_AEAD_TAG_LEN);
        if (ss_aead_encrypt_next(&s->tx_aead, data, first, s->c_tx.data + s->c_tx.len) != 0) {
            return -1;
        }
        s->c_tx.len += first + SS2022_AEAD_TAG_LEN;
        s->resp_hdr_sent = true;
        off += first;
    }

    while (off < len) {
        size_t chunk = len - off;
        if (chunk > SS2022_MAX_CHUNK_LEN) chunk = SS2022_MAX_CHUNK_LEN;
        uint8_t lp[2], le[2 + SS2022_AEAD_TAG_LEN];
        ss_write_u16be(lp, (uint16_t)chunk);
        if (ss_aead_encrypt_next(&s->tx_aead, lp, 2, le) != 0) return -1;
        ss_buf_ensure(&s->c_tx, sizeof(le) + chunk + SS2022_AEAD_TAG_LEN);
        ss_buf_append(&s->c_tx, le, sizeof(le));
        if (ss_aead_encrypt_next(&s->tx_aead, data + off, chunk, s->c_tx.data + s->c_tx.len) != 0) {
            return -1;
        }
        s->c_tx.len += chunk + SS2022_AEAD_TAG_LEN;
        off += chunk;
    }
    return 0;
}

static void srv_upstream_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    srv_tcp_sess_t *s = (srv_tcp_sess_t *)w->arg;
    if (!s || s->closing) return;

    if (!s->u_connected) {
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(s->ufd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
            srv_sess_close(s);
            return;
        }
        s->u_connected = true;
    }

    if (events & SS_EV_WRITE) {
        if (srv_flush_buf(s->srv->loop, s->ufd, &s->uio, &s->u_tx) != 0) {
            srv_sess_close(s);
            return;
        }
    }

    if (events & (SS_EV_READ | SS_EV_EOF | SS_EV_ERROR)) {
        uint8_t buf[32768];
        while (1) {
            ssize_t n = recv(s->ufd, buf, sizeof(buf), 0);
            if (n > 0) {
                if (srv_pack_response_data(s, buf, (size_t)n) != 0 ||
                    srv_flush_buf(s->srv->loop, s->cfd, &s->cio, &s->c_tx) != 0) {
                    srv_sess_close(s);
                    return;
                }
            } else if (n == 0) {
                if (ss_buf_readable(&s->c_tx) == 0) {
                    srv_sess_close(s);
                }
                return;
            } else if (errno == EINTR) {
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            } else {
                srv_sess_close(s);
                return;
            }
        }
    }
}

static int srv_connect_upstream(srv_tcp_sess_t *s) {
    ss_addr_t connect_dst = s->target;
    if (s->srv->redirect_all_to_mock && s->srv->mock_http_port > 0) {
        ss_addr_set_host_port(&connect_dst, "127.0.0.1", s->srv->mock_http_port);
    }

    struct sockaddr_storage ss;
    socklen_t slen = 0;
    if (connect_dst.atyp == SS_ATYP_DOMAIN) {
        char pstr[16];
        snprintf(pstr, sizeof(pstr), "%u", connect_dst.port);
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(connect_dst.u.domain, pstr, &hints, &res) != 0 || !res) {
            return -1;
        }
        memcpy(&ss, res->ai_addr, res->ai_addrlen);
        slen = (socklen_t)res->ai_addrlen;
        freeaddrinfo(res);
    } else if (ss_addr_to_sockaddr(&connect_dst, &ss, &slen) != 0) {
        return -1;
    }

    int fd = socket(ss.ss_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    ss_set_cloexec(fd);
    ss_set_nonblocking(fd);
    ss_set_nosigpipe(fd);
    ss_set_tcp_nodelay(fd);

    int rc = connect(fd, (struct sockaddr *)&ss, slen);
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    s->ufd = fd;
    s->u_connected = (rc == 0);
    ss_io_start(s->srv->loop, &s->uio, fd,
                SS_EV_READ | ((!s->u_connected || ss_buf_readable(&s->u_tx) > 0) ? SS_EV_WRITE : 0),
                srv_upstream_io_cb, s);
    if (s->u_connected && ss_buf_readable(&s->u_tx) > 0) {
        return srv_flush_buf(s->srv->loop, s->ufd, &s->uio, &s->u_tx);
    }
    return 0;
}

static int srv_process_client_rx(srv_tcp_sess_t *s) {
    const ss_node_t *node = &s->srv->node;
    const uint8_t *final_upsk = node->psks[node->psk_count - 1];
    size_t eih_len = (node->psk_count > 1) ? ((node->psk_count - 1) * 16) : 0;

    while (ss_buf_readable(&s->c_rx) > 0) {
        if (s->rx_state == SRV_RX_WAIT_FIXED) {
            size_t needed = node->salt_len + eih_len + 11 + SS2022_AEAD_TAG_LEN;
            if (ss_buf_readable(&s->c_rx) < needed) return 0;
            const uint8_t *p = ss_buf_read_ptr(&s->c_rx);
            memcpy(s->req_salt, p, node->salt_len);

            if (eih_len > 0 && ss2022_verify_tcp_eih(node, s->req_salt, p + node->salt_len, eih_len) != 0) {
                LOG_WARN("TestServer: SIP023 TCP EIH verification failed");
                return -1;
            }
            uint8_t subkey[32];
            ss2022_derive_session_subkey(final_upsk, node->key_len, s->req_salt, node->salt_len, subkey);
            if (ss_aead_ctx_init(&s->rx_aead, node->cipher, subkey, node->key_len, false) != 0) {
                return -1;
            }
            sodium_memzero(subkey, sizeof(subkey));

            uint8_t fixed[11];
            if (ss_aead_decrypt_next(&s->rx_aead,
                                     p + node->salt_len + eih_len,
                                     11 + SS2022_AEAD_TAG_LEN,
                                     fixed) != 0) {
                LOG_WARN("TestServer: fixed header AEAD decrypt failed");
                return -1;
            }
            if (fixed[0] != 0x00 || !ss2022_validate_timestamp(ss_read_u64be(fixed + 1), ss_epoch_sec())) {
                LOG_WARN("TestServer: invalid header type or timestamp");
                return -1;
            }
            s->var_hdr_len = ss_read_u16be(fixed + 9);
            ss_buf_consume(&s->c_rx, needed);
            s->rx_state = SRV_RX_WAIT_VAR_HDR;
        } else if (s->rx_state == SRV_RX_WAIT_VAR_HDR) {
            size_t needed = (size_t)s->var_hdr_len + SS2022_AEAD_TAG_LEN;
            if (ss_buf_readable(&s->c_rx) < needed) return 0;
            uint8_t *vplain = (uint8_t *)malloc(s->var_hdr_len + 1);
            if (!vplain) return -1;
            if (ss_aead_decrypt_next(&s->rx_aead, ss_buf_read_ptr(&s->c_rx), needed, vplain) != 0) {
                free(vplain);
                return -1;
            }
            ss_buf_consume(&s->c_rx, needed);

            int alen = ss_addr_decode_socks(&s->target, vplain, s->var_hdr_len);
            if (alen <= 0 || (size_t)alen + 2 > s->var_hdr_len) {
                free(vplain);
                return -1;
            }
            uint16_t pad_len = ss_read_u16be(vplain + alen);
            if (pad_len > SS2022_MAX_PADDING || (size_t)alen + 2 + pad_len > s->var_hdr_len) {
                free(vplain);
                return -1;
            }
            size_t init_off = (size_t)alen + 2 + (size_t)pad_len;
            size_t init_len = (size_t)s->var_hdr_len - init_off;
            if (pad_len == 0 && init_len == 0) {
                /* SIP022 violation: empty padding AND empty initial payload */
                free(vplain);
                return -1;
            }
            if (init_len > 0) {
                ss_buf_append(&s->u_tx, vplain + init_off, init_len);
            }
            free(vplain);

            if (srv_connect_upstream(s) != 0) {
                return -1;
            }
            s->rx_state = SRV_RX_WAIT_CHUNK_LEN;
        } else if (s->rx_state == SRV_RX_WAIT_CHUNK_LEN) {
            if (ss_buf_readable(&s->c_rx) < 2 + SS2022_AEAD_TAG_LEN) return 0;
            uint8_t lp[2];
            if (ss_aead_decrypt_next(&s->rx_aead, ss_buf_read_ptr(&s->c_rx), 2 + SS2022_AEAD_TAG_LEN, lp) != 0) {
                return -1;
            }
            ss_buf_consume(&s->c_rx, 2 + SS2022_AEAD_TAG_LEN);
            s->chunk_len = ss_read_u16be(lp);
            if (s->chunk_len == 0) return -1;
            s->rx_state = SRV_RX_WAIT_CHUNK_DATA;
        } else if (s->rx_state == SRV_RX_WAIT_CHUNK_DATA) {
            size_t needed = (size_t)s->chunk_len + SS2022_AEAD_TAG_LEN;
            if (ss_buf_readable(&s->c_rx) < needed) return 0;
            ss_buf_ensure(&s->u_tx, s->chunk_len);
            if (ss_aead_decrypt_next(&s->rx_aead,
                                     ss_buf_read_ptr(&s->c_rx),
                                     needed,
                                     s->u_tx.data + s->u_tx.len) != 0) {
                return -1;
            }
            s->u_tx.len += s->chunk_len;
            ss_buf_consume(&s->c_rx, needed);
            s->rx_state = SRV_RX_WAIT_CHUNK_LEN;
            if (s->u_connected && srv_flush_buf(s->srv->loop, s->ufd, &s->uio, &s->u_tx) != 0) {
                return -1;
            }
        }
    }
    return 0;
}

static void srv_client_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    srv_tcp_sess_t *s = (srv_tcp_sess_t *)w->arg;
    if (!s || s->closing) return;

    if (events & SS_EV_WRITE) {
        if (srv_flush_buf(s->srv->loop, s->cfd, &s->cio, &s->c_tx) != 0) {
            srv_sess_close(s);
            return;
        }
    }
    if (events & (SS_EV_READ | SS_EV_EOF | SS_EV_ERROR)) {
        uint8_t buf[32768];
        while (1) {
            ssize_t n = recv(s->cfd, buf, sizeof(buf), 0);
            if (n > 0) {
                ss_buf_append(&s->c_rx, buf, (size_t)n);
                if (srv_process_client_rx(s) != 0) {
                    srv_sess_close(s);
                    return;
                }
            } else if (n == 0) {
                srv_sess_close(s);
                return;
            } else if (errno == EINTR) {
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            } else {
                srv_sess_close(s);
                return;
            }
        }
    }
}

static void srv_tcp_accept_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    test_srv_t *srv = (test_srv_t *)w->arg;
    while (1) {
        int cfd = accept(srv->tcp_listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        ss_set_cloexec(cfd);
        ss_set_nonblocking(cfd);
        ss_set_nosigpipe(cfd);
        ss_set_tcp_nodelay(cfd);

        srv_tcp_sess_t *s = (srv_tcp_sess_t *)calloc(1, sizeof(*s));
        s->srv = srv;
        s->cfd = cfd;
        s->ufd = -1;
        ss_buf_init(&s->c_rx, 8192);
        ss_buf_init(&s->c_tx, 8192);
        ss_buf_init(&s->u_tx, 8192);
        ss_io_start(srv->loop, &s->cio, cfd, SS_EV_READ, srv_client_io_cb, s);
    }
}

/* Built-in UDP SIP022 echo/relay handler on test server */
static void srv_udp_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    test_srv_t *srv = (test_srv_t *)w->arg;
    const ss_node_t *node = &srv->node;
    const uint8_t *final_upsk = node->psks[node->psk_count - 1];
    size_t eih_len = (node->psk_count > 1) ? ((node->psk_count - 1) * 16) : 0;

    uint8_t pkt[65536];
    uint8_t plain[65536];
    while (1) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(srv->udp_listen_fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&from, &flen);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        size_t pkt_len = (size_t)n;
        uint64_t client_sid = 0;
        size_t pos = 0;
        size_t plain_len = 0;

        if (node->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
            if (pkt_len < 24 + 16 + 27) continue;
            plain_len = pkt_len - 24 - 16;
            if (ss_aead_oneshot_decrypt(node->cipher, final_upsk, 32, pkt, 24,
                                        pkt + 24, pkt_len - 24, plain) != 0) {
                continue;
            }
            client_sid = ss_read_u64be(plain);
            pos = 16;
        } else {
            if (pkt_len < 16 + eih_len + 16 + 15) continue;
            uint8_t sep_plain[16];
            if (ss2022_aes_ecb_decrypt_block(node->psks[0], node->key_len, pkt, sep_plain) != 0) {
                continue;
            }
            if (eih_len > 0 && ss2022_verify_udp_eih(node, sep_plain, pkt + 16, eih_len) != 0) {
                continue;
            }
            client_sid = ss_read_u64be(sep_plain);
            uint8_t c_subkey[32];
            ss2022_derive_session_subkey(final_upsk, node->key_len, sep_plain, 8, c_subkey);
            plain_len = pkt_len - 16 - eih_len - 16;
            if (ss_aead_oneshot_decrypt(node->cipher, c_subkey, node->key_len, sep_plain + 4, 12,
                                        pkt + 16 + eih_len, pkt_len - 16 - eih_len, plain) != 0) {
                continue;
            }
            pos = 0;
        }

        if (plain_len < pos + 11) continue;
        uint8_t mtype = plain[pos++];
        uint64_t ts = ss_read_u64be(plain + pos); pos += 8;
        uint16_t pad_len = ss_read_u16be(plain + pos); pos += 2;
        if (mtype != 0x00 || !ss2022_validate_timestamp(ts, ss_epoch_sec())) continue;
        if (plain_len < pos + pad_len) continue;
        pos += pad_len;

        ss_addr_t target;
        int alen = ss_addr_decode_socks(&target, plain + pos, plain_len - pos);
        if (alen <= 0) continue;
        pos += (size_t)alen;

        const uint8_t *udata = plain + pos;
        size_t udata_len = plain_len - pos;

        /* Build echo reply payload showing target ATYP/host seen by server + original payload */
        char tstr[320];
        ss_addr_format(&target, tstr, sizeof(tstr));
        uint8_t reply_payload[65536];
        int pfx = snprintf((char *)reply_payload, 512, "UDP-OK[%s]:", tstr);
        if (pfx < 0) continue;
        if ((size_t)pfx + udata_len > sizeof(reply_payload)) continue;
        memcpy(reply_payload + pfx, udata, udata_len);
        size_t rdata_len = (size_t)pfx + udata_len;

        /* Encode Server-to-Client SIP022 UDP packet */
        uint8_t addr_enc[270];
        int r_alen = ss_addr_encode_socks(&target, addr_enc, sizeof(addr_enc));
        uint64_t spkt_id = srv->srv_udp_pkt_id++;

        uint8_t rbody[65536];
        uint8_t out_wire[65536];
        size_t rb = 0;
        if (node->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
            ss_write_u64be(rbody + rb, srv->srv_udp_session_id); rb += 8;
            ss_write_u64be(rbody + rb, spkt_id);                 rb += 8;
            rbody[rb++] = 0x01;
            ss_write_u64be(rbody + rb, ss_epoch_sec());          rb += 8;
            ss_write_u64be(rbody + rb, client_sid);              rb += 8;
            ss_write_u16be(rbody + rb, 4);                       rb += 2;
            ss_crypto_random_bytes(rbody + rb, 4);               rb += 4;
            memcpy(rbody + rb, addr_enc, (size_t)r_alen);        rb += (size_t)r_alen;
            memcpy(rbody + rb, reply_payload, rdata_len);        rb += rdata_len;

            ss_crypto_random_bytes(out_wire, 24);
            if (ss_aead_oneshot_encrypt(node->cipher, final_upsk, 32, out_wire, 24,
                                        rbody, rb, out_wire + 24) == 0) {
                sendto(srv->udp_listen_fd, out_wire, 24 + rb + 16, 0, (struct sockaddr *)&from, flen);
            }
        } else {
            uint8_t sep_plain[16];
            ss_write_u64be(sep_plain, srv->srv_udp_session_id);
            ss_write_u64be(sep_plain + 8, spkt_id);
            ss2022_aes_ecb_encrypt_block(final_upsk, node->key_len, sep_plain, out_wire);

            rbody[rb++] = 0x01;
            ss_write_u64be(rbody + rb, ss_epoch_sec());          rb += 8;
            ss_write_u64be(rbody + rb, client_sid);              rb += 8;
            ss_write_u16be(rbody + rb, 4);                       rb += 2;
            ss_crypto_random_bytes(rbody + rb, 4);               rb += 4;
            memcpy(rbody + rb, addr_enc, (size_t)r_alen);        rb += (size_t)r_alen;
            memcpy(rbody + rb, reply_payload, rdata_len);        rb += rdata_len;

            if (ss_aead_oneshot_encrypt(node->cipher, srv->srv_udp_subkey, node->key_len,
                                        sep_plain + 4, 12, rbody, rb, out_wire + 16) == 0) {
                sendto(srv->udp_listen_fd, out_wire, 16 + rb + 16, 0, (struct sockaddr *)&from, flen);
            }
        }
    }
}

/* Built-in mock HTTP target responder so E2E tests work deterministically with zero external servers */
typedef struct {
    ss_loop_t *loop;
    int fd;
    ss_io_t io;
    ss_buf_t rx;
} mock_http_client_t;

static void mock_http_client_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    mock_http_client_t *mc = (mock_http_client_t *)w->arg;
    if (events & (SS_EV_READ | SS_EV_EOF | SS_EV_ERROR)) {
        uint8_t buf[4096];
        ssize_t n = recv(mc->fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            ss_io_stop(loop, &mc->io);
            close(mc->fd);
            ss_buf_free(&mc->rx);
            free(mc);
            return;
        }
        ss_buf_append(&mc->rx, buf, (size_t)n);
        const char *p = (const char *)ss_buf_read_ptr(&mc->rx);
        size_t len = ss_buf_readable(&mc->rx);
        bool done = false;
        for (size_t i = 0; i + 3 < len; i++) {
            if (p[i] == '\r' && p[i + 1] == '\n' && p[i + 2] == '\r' && p[i + 3] == '\n') {
                done = true;
                break;
            }
        }
        if (done) {
            char first_line[256] = {0};
            size_t fl = 0;
            while (fl < len && fl + 1 < sizeof(first_line) && p[fl] != '\r' && p[fl] != '\n') {
                first_line[fl] = p[fl];
                fl++;
            }
            first_line[fl] = '\0';

            char body[512];
            int blen = snprintf(body, sizeof(body), "SS2022-E2E-OK|%s\n", first_line);
            char resp[768];
            int rlen = snprintf(resp, sizeof(resp),
                                "HTTP/1.1 200 OK\r\n"
                                "Content-Type: text/plain\r\n"
                                "Content-Length: %d\r\n"
                                "Connection: close\r\n\r\n%s",
                                blen, body);
            send(mc->fd, resp, (size_t)rlen, 0);
            ss_io_stop(loop, &mc->io);
            close(mc->fd);
            ss_buf_free(&mc->rx);
            free(mc);
        }
    }
}

static void mock_http_accept_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    if (!(events & SS_EV_READ)) return;
    while (1) {
        int cfd = accept(w->fd, NULL, NULL);
        if (cfd < 0) break;
        ss_set_cloexec(cfd);
        ss_set_nonblocking(cfd);
        ss_set_nosigpipe(cfd);
        mock_http_client_t *mc = (mock_http_client_t *)calloc(1, sizeof(*mc));
        mc->loop = loop;
        mc->fd = cfd;
        ss_buf_init(&mc->rx, 1024);
        ss_io_start(loop, &mc->io, cfd, SS_EV_READ, mock_http_client_cb, mc);
    }
}

static void on_sig(ss_loop_t *loop, int signo, void *arg) {
    (void)signo;
    (void)arg;
    ss_loop_stop(loop);
}

int main(int argc, char **argv) {
    if (ss_crypto_global_init() != 0) return 1;
    ss_log_init(SS_LOG_INFO, NULL);

    const char *bind_host = "127.0.0.1";
    uint16_t port = 18388;
    const char *method = "2022-blake3-aes-256-gcm";
    const char *password = NULL;
    uint16_t mock_http_port = 0;
    bool redirect_mock = false;

    static struct option opts[] = {
        {"bind",          required_argument, NULL, 'b'},
        {"port",          required_argument, NULL, 'p'},
        {"method",        required_argument, NULL, 'm'},
        {"password",      required_argument, NULL, 'k'},
        {"mock-http",     required_argument, NULL, 'H'},
        {"redirect-mock", no_argument,       NULL, 'R'},
        {NULL, 0, NULL, 0}
    };

    int ch;
    while ((ch = getopt_long(argc, argv, "b:p:m:k:H:R", opts, NULL)) != -1) {
        switch (ch) {
            case 'b': bind_host = optarg; break;
            case 'p': port = (uint16_t)atoi(optarg); break;
            case 'm': method = optarg; break;
            case 'k': password = optarg; break;
            case 'H': mock_http_port = (uint16_t)atoi(optarg); break;
            case 'R': redirect_mock = true; break;
            default: return 1;
        }
    }
    if (!password) {
        fprintf(stderr, "Usage: ss2022-test-server -b <ip4|ip6> -p <port> -m <method> -k <psk> [-H mock_http_port -R]\n");
        return 1;
    }

    test_srv_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.tcp_listen_fd = -1;
    srv.udp_listen_fd = -1;
    srv.mock_http_fd = -1;
    srv.mock_http_port = mock_http_port;
    srv.redirect_all_to_mock = redirect_mock;

    snprintf(srv.node.name, sizeof(srv.node.name), "test-srv");
    snprintf(srv.node.server, sizeof(srv.node.server), "%s", bind_host);
    srv.node.server_port = port;
    snprintf(srv.node.method, sizeof(srv.node.method), "%s", method);
    snprintf(srv.node.password, sizeof(srv.node.password), "%s", password);
    char err[256] = {0};
    if (ss_node_validate_and_parse_keys(&srv.node, err, sizeof(err)) != 0) {
        fprintf(stderr, "Server key error: %s\n", err);
        return 1;
    }

    uint8_t sid_b[8];
    ss_crypto_random_bytes(sid_b, 8);
    srv.srv_udp_session_id = ss_read_u64be(sid_b);
    if (srv.node.cipher != SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        const uint8_t *final_upsk = srv.node.psks[srv.node.psk_count - 1];
        ss2022_derive_session_subkey(final_upsk, srv.node.key_len, sid_b, 8, srv.srv_udp_subkey);
    }

    ss_addr_t baddr;
    if (ss_addr_set_host_port(&baddr, bind_host, port) != 0) {
        fprintf(stderr, "Invalid bind host '%s'\n", bind_host);
        return 1;
    }
    struct sockaddr_storage bss;
    socklen_t blen = 0;
    ss_addr_to_sockaddr(&baddr, &bss, &blen);

    srv.loop = ss_loop_create();
    ss_loop_on_signal(srv.loop, SIGINT, on_sig, NULL);
    ss_loop_on_signal(srv.loop, SIGTERM, on_sig, NULL);

    int one = 1;
    srv.tcp_listen_fd = socket(bss.ss_family, SOCK_STREAM, 0);
    setsockopt(srv.tcp_listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bss.ss_family == AF_INET6) {
        setsockopt(srv.tcp_listen_fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    }
    ss_set_cloexec(srv.tcp_listen_fd);
    ss_set_nonblocking(srv.tcp_listen_fd);
    if (bind(srv.tcp_listen_fd, (struct sockaddr *)&bss, blen) < 0 || listen(srv.tcp_listen_fd, 128) < 0) {
        perror("test-server TCP bind/listen");
        return 1;
    }
    ss_io_start(srv.loop, &srv.tcp_listen_io, srv.tcp_listen_fd, SS_EV_READ, srv_tcp_accept_cb, &srv);

    srv.udp_listen_fd = socket(bss.ss_family, SOCK_DGRAM, 0);
    setsockopt(srv.udp_listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bss.ss_family == AF_INET6) {
        setsockopt(srv.udp_listen_fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    }
    ss_set_cloexec(srv.udp_listen_fd);
    ss_set_nonblocking(srv.udp_listen_fd);
    if (bind(srv.udp_listen_fd, (struct sockaddr *)&bss, blen) < 0) {
        perror("test-server UDP bind");
        return 1;
    }
    ss_io_start(srv.loop, &srv.udp_listen_io, srv.udp_listen_fd, SS_EV_READ, srv_udp_io_cb, &srv);

    if (mock_http_port > 0) {
        struct sockaddr_in msin;
        memset(&msin, 0, sizeof(msin));
        msin.sin_len = sizeof(msin);
        msin.sin_family = AF_INET;
        msin.sin_port = htons(mock_http_port);
        inet_pton(AF_INET, "127.0.0.1", &msin.sin_addr);

        srv.mock_http_fd = socket(AF_INET, SOCK_STREAM, 0);
        setsockopt(srv.mock_http_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        ss_set_cloexec(srv.mock_http_fd);
        ss_set_nonblocking(srv.mock_http_fd);
        if (bind(srv.mock_http_fd, (struct sockaddr *)&msin, sizeof(msin)) < 0 || listen(srv.mock_http_fd, 64) < 0) {
            perror("mock HTTP bind/listen");
            return 1;
        }
        ss_io_start(srv.loop, &srv.mock_http_io, srv.mock_http_fd, SS_EV_READ, mock_http_accept_cb, &srv);
    }

    LOG_INFO("ss2022-test-server listening on %s:%u (%s, keys=%zu)",
             bind_host, port, srv.node.method, srv.node.psk_count);
    ss_loop_run(srv.loop);

    if (srv.mock_http_fd >= 0) { ss_io_stop(srv.loop, &srv.mock_http_io); close(srv.mock_http_fd); }
    ss_io_stop(srv.loop, &srv.tcp_listen_io); close(srv.tcp_listen_fd);
    ss_io_stop(srv.loop, &srv.udp_listen_io); close(srv.udp_listen_fd);
    ss_loop_destroy(srv.loop);
    return 0;
}
