#include "protocol/ss2022_tcp.h"

#include <sodium.h>
#include <stdlib.h>
#include <string.h>

#define SS2022_HDR_TYPE_CLIENT 0x00
#define SS2022_HDR_TYPE_SERVER 0x01

int ss2022_tcp_stream_init(ss2022_tcp_stream_t *st, const ss_node_t *node) {
    if (!st || !node || node->psk_count == 0) {
        return -1;
    }
    memset(st, 0, sizeof(*st));
    st->node = node;
    st->rx_state = SS2022_TCP_RX_WAIT_RESP_HDR;
    return 0;
}

void ss2022_tcp_stream_free(ss2022_tcp_stream_t *st) {
    if (!st) {
        return;
    }
    ss_aead_ctx_free(&st->tx_aead);
    ss_aead_ctx_free(&st->rx_aead);
    sodium_memzero(st->req_salt, sizeof(st->req_salt));
    sodium_memzero(st->resp_salt, sizeof(st->resp_salt));
}

ssize_t ss2022_tcp_pack_client_handshake(ss2022_tcp_stream_t *st,
                                         const ss_addr_t *target,
                                         const uint8_t *initial_payload,
                                         size_t initial_len,
                                         ss_buf_t *wire_out) {
    if (!st || !st->node || !target || !wire_out || st->handshake_sent) {
        return -1;
    }
    const ss_node_t *node = st->node;
    const uint8_t *final_upsk = node->psks[node->psk_count - 1];

    ss_crypto_random_bytes(st->req_salt, node->salt_len);

    uint8_t req_subkey[32];
    ss2022_derive_session_subkey(final_upsk, node->key_len, st->req_salt, node->salt_len, req_subkey);
    if (ss_aead_ctx_init(&st->tx_aead, node->cipher, req_subkey, node->key_len, true) != 0) {
        sodium_memzero(req_subkey, sizeof(req_subkey));
        return -1;
    }
    sodium_memzero(req_subkey, sizeof(req_subkey));

    /* Encode SOCKS target address */
    uint8_t addr_buf[270];
    int addr_len = ss_addr_encode_socks(target, addr_buf, sizeof(addr_buf));
    if (addr_len <= 0) {
        return -1;
    }

    /* Choose random padding length (SIP022 requires padding_len >= 1 if initial_payload is empty) */
    uint16_t pad_len = (initial_len == 0)
                           ? ss_crypto_random_range(32, 256)
                           : (initial_len < 128 ? ss_crypto_random_range(16, 128)
                                                : ss_crypto_random_range(0, 64));
    if (pad_len > SS2022_MAX_PADDING) {
        pad_len = SS2022_MAX_PADDING;
    }

    size_t var_hdr_overhead = (size_t)addr_len + 2 + (size_t)pad_len;
    size_t max_init_take = (SS2022_MAX_CHUNK_LEN > var_hdr_overhead)
                               ? (SS2022_MAX_CHUNK_LEN - var_hdr_overhead)
                               : 0;
    size_t take_init = (initial_len < max_init_take) ? initial_len : max_init_take;
    uint16_t var_hdr_len = (uint16_t)(var_hdr_overhead + take_init);

    /* 1) Request Salt + optional SIP023 EIH */
    uint8_t eih_buf[SS2022_MAX_PSK_CHAIN * 16];
    size_t eih_len = 0;
    if (ss2022_build_tcp_eih(node, st->req_salt, eih_buf, &eih_len) != 0) {
        return -1;
    }

    /* 2) Fixed-length request header plaintext (11 bytes): type(1) || epoch_sec(8) || var_hdr_len(2) */
    uint8_t fixed_plain[11];
    fixed_plain[0] = SS2022_HDR_TYPE_CLIENT;
    ss_write_u64be(fixed_plain + 1, ss_epoch_sec());
    ss_write_u16be(fixed_plain + 9, var_hdr_len);

    uint8_t fixed_enc[11 + SS2022_AEAD_TAG_LEN];
    if (ss_aead_encrypt_next(&st->tx_aead, fixed_plain, sizeof(fixed_plain), fixed_enc) != 0) {
        return -1;
    }

    /* 3) Variable-length request header plaintext */
    uint8_t *var_plain = (uint8_t *)malloc((size_t)var_hdr_len + SS2022_AEAD_TAG_LEN + (size_t)var_hdr_len);
    if (!var_plain) {
        return -1;
    }
    uint8_t *var_enc = var_plain + var_hdr_len;

    size_t pos = 0;
    memcpy(var_plain + pos, addr_buf, (size_t)addr_len);
    pos += (size_t)addr_len;
    ss_write_u16be(var_plain + pos, pad_len);
    pos += 2;
    if (pad_len > 0) {
        ss_crypto_random_bytes(var_plain + pos, pad_len);
        pos += pad_len;
    }
    if (take_init > 0 && initial_payload) {
        memcpy(var_plain + pos, initial_payload, take_init);
        pos += take_init;
    }

    if (ss_aead_encrypt_next(&st->tx_aead, var_plain, var_hdr_len, var_enc) != 0) {
        free(var_plain);
        return -1;
    }

    size_t total_wire = node->salt_len + eih_len + sizeof(fixed_enc) + (size_t)var_hdr_len + SS2022_AEAD_TAG_LEN;
    if (ss_buf_ensure(wire_out, total_wire) != 0) {
        free(var_plain);
        return -1;
    }
    ss_buf_append(wire_out, st->req_salt, node->salt_len);
    if (eih_len > 0) {
        ss_buf_append(wire_out, eih_buf, eih_len);
    }
    ss_buf_append(wire_out, fixed_enc, sizeof(fixed_enc));
    ss_buf_append(wire_out, var_enc, (size_t)var_hdr_len + SS2022_AEAD_TAG_LEN);

    free(var_plain);
    st->handshake_sent = true;
    return (ssize_t)take_init;
}

int ss2022_tcp_encrypt_chunks(ss2022_tcp_stream_t *st,
                              const uint8_t *plain,
                              size_t plain_len,
                              ss_buf_t *wire_out) {
    if (!st || !st->handshake_sent || !wire_out) {
        return -1;
    }
    if (plain_len == 0) {
        return 0;
    }

    size_t off = 0;
    while (off < plain_len) {
        size_t chunk = plain_len - off;
        if (chunk > SS2022_MAX_CHUNK_LEN) {
            chunk = SS2022_MAX_CHUNK_LEN;
        }
        uint8_t len_plain[2];
        uint8_t len_enc[2 + SS2022_AEAD_TAG_LEN];
        ss_write_u16be(len_plain, (uint16_t)chunk);

        if (ss_aead_encrypt_next(&st->tx_aead, len_plain, 2, len_enc) != 0) {
            return -1;
        }
        if (ss_buf_ensure(wire_out, sizeof(len_enc) + chunk + SS2022_AEAD_TAG_LEN) != 0) {
            return -1;
        }
        ss_buf_append(wire_out, len_enc, sizeof(len_enc));

        if (ss_aead_encrypt_next(&st->tx_aead,
                                 plain + off,
                                 chunk,
                                 wire_out->data + wire_out->len) != 0) {
            return -1;
        }
        wire_out->len += chunk + SS2022_AEAD_TAG_LEN;
        off += chunk;
    }
    return 0;
}

int ss2022_tcp_decrypt_feed(ss2022_tcp_stream_t *st,
                            ss_buf_t *wire_in,
                            ss_buf_t *plain_out) {
    if (!st || !st->node || !wire_in || !plain_out || st->rx_state == SS2022_TCP_RX_ERROR) {
        return -1;
    }
    const ss_node_t *node = st->node;
    const uint8_t *final_upsk = node->psks[node->psk_count - 1];

    while (ss_buf_readable(wire_in) > 0) {
        if (st->rx_state == SS2022_TCP_RX_WAIT_RESP_HDR) {
            /* Wire layout: resp_salt(salt_len) + AEAD(type[1] || ts[8] || req_salt[salt_len] || len[2]) */
            size_t fixed_plain_len = 1 + 8 + node->salt_len + 2;
            size_t needed = node->salt_len + fixed_plain_len + SS2022_AEAD_TAG_LEN;
            if (ss_buf_readable(wire_in) < needed) {
                return 0;
            }
            const uint8_t *p = ss_buf_read_ptr(wire_in);
            memcpy(st->resp_salt, p, node->salt_len);

            uint8_t resp_subkey[32];
            ss2022_derive_session_subkey(final_upsk, node->key_len, st->resp_salt, node->salt_len, resp_subkey);
            if (ss_aead_ctx_init(&st->rx_aead, node->cipher, resp_subkey, node->key_len, false) != 0) {
                sodium_memzero(resp_subkey, sizeof(resp_subkey));
                st->rx_state = SS2022_TCP_RX_ERROR;
                return -1;
            }
            sodium_memzero(resp_subkey, sizeof(resp_subkey));

            uint8_t hdr_plain[64];
            if (ss_aead_decrypt_next(&st->rx_aead,
                                     p + node->salt_len,
                                     fixed_plain_len + SS2022_AEAD_TAG_LEN,
                                     hdr_plain) != 0) {
                LOG_WARN("SIP022 TCP response header AEAD auth failed");
                st->rx_state = SS2022_TCP_RX_ERROR;
                return -1;
            }

            uint8_t hdr_type = hdr_plain[0];
            uint64_t srv_ts = ss_read_u64be(hdr_plain + 1);
            const uint8_t *echoed_salt = hdr_plain + 9;
            uint16_t first_len = ss_read_u16be(hdr_plain + 9 + node->salt_len);

            if (hdr_type != SS2022_HDR_TYPE_SERVER) {
                LOG_WARN("SIP022 TCP invalid response header type=%u", hdr_type);
                st->rx_state = SS2022_TCP_RX_ERROR;
                return -1;
            }
            if (!ss2022_validate_timestamp(srv_ts, ss_epoch_sec())) {
                LOG_WARN("SIP022 TCP response timestamp out of +-30s tolerance (srv=%llu, local=%llu)",
                         (unsigned long long)srv_ts, (unsigned long long)ss_epoch_sec());
                st->rx_state = SS2022_TCP_RX_ERROR;
                return -1;
            }
            if (sodium_memcmp(echoed_salt, st->req_salt, node->salt_len) != 0) {
                LOG_WARN("SIP022 TCP response request_salt mismatch");
                st->rx_state = SS2022_TCP_RX_ERROR;
                return -1;
            }

            ss_buf_consume(wire_in, needed);
            st->pending_chunk_len = first_len;
            st->rx_state = (first_len > 0) ? SS2022_TCP_RX_WAIT_FIRST_PAYLOAD : SS2022_TCP_RX_WAIT_CHUNK_LEN;
        } else if (st->rx_state == SS2022_TCP_RX_WAIT_CHUNK_LEN) {
            size_t needed = 2 + SS2022_AEAD_TAG_LEN;
            if (ss_buf_readable(wire_in) < needed) {
                return 0;
            }
            uint8_t len_plain[2];
            if (ss_aead_decrypt_next(&st->rx_aead, ss_buf_read_ptr(wire_in), needed, len_plain) != 0) {
                LOG_WARN("SIP022 TCP chunk length AEAD auth failed");
                st->rx_state = SS2022_TCP_RX_ERROR;
                return -1;
            }
            ss_buf_consume(wire_in, needed);
            st->pending_chunk_len = ss_read_u16be(len_plain);
            if (st->pending_chunk_len == 0) {
                LOG_WARN("SIP022 TCP zero-length data chunk invalid");
                st->rx_state = SS2022_TCP_RX_ERROR;
                return -1;
            }
            st->rx_state = SS2022_TCP_RX_WAIT_CHUNK_PAYLOAD;
        } else if (st->rx_state == SS2022_TCP_RX_WAIT_FIRST_PAYLOAD ||
                   st->rx_state == SS2022_TCP_RX_WAIT_CHUNK_PAYLOAD) {
            size_t clen = (size_t)st->pending_chunk_len;
            size_t needed = clen + SS2022_AEAD_TAG_LEN;
            if (ss_buf_readable(wire_in) < needed) {
                return 0;
            }
            if (ss_buf_ensure(plain_out, clen) != 0) {
                st->rx_state = SS2022_TCP_RX_ERROR;
                return -1;
            }
            if (ss_aead_decrypt_next(&st->rx_aead,
                                     ss_buf_read_ptr(wire_in),
                                     needed,
                                     plain_out->data + plain_out->len) != 0) {
                LOG_WARN("SIP022 TCP payload chunk AEAD auth failed");
                st->rx_state = SS2022_TCP_RX_ERROR;
                return -1;
            }
            plain_out->len += clen;
            ss_buf_consume(wire_in, needed);
            st->pending_chunk_len = 0;
            st->rx_state = SS2022_TCP_RX_WAIT_CHUNK_LEN;
        }
    }
    return 0;
}
