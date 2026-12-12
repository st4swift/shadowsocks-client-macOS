#include "protocol/ss2022_udp.h"

#include <sodium.h>
#include <string.h>

#define SS2022_UDP_TYPE_CLIENT 0x00
#define SS2022_UDP_TYPE_SERVER 0x01

int ss2022_udp_session_init(ss2022_udp_session_t *sess, const ss_node_t *node) {
    if (!sess || !node || node->psk_count == 0) {
        return -1;
    }
    memset(sess, 0, sizeof(*sess));
    sess->node = node;

    uint8_t sid_bytes[8];
    ss_crypto_random_bytes(sid_bytes, sizeof(sid_bytes));
    sess->client_session_id = ss_read_u64be(sid_bytes);
    sess->next_packet_id = 0;

    if (node->cipher != SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        const uint8_t *final_upsk = node->psks[node->psk_count - 1];
        ss2022_derive_session_subkey(final_upsk, node->key_len, sid_bytes, 8, sess->client_subkey);
    }
    ss_replay_window_init(&sess->server_replay);
    return 0;
}

void ss2022_udp_session_free(ss2022_udp_session_t *sess) {
    if (!sess) {
        return;
    }
    sodium_memzero(sess->client_subkey, sizeof(sess->client_subkey));
    sodium_memzero(sess->server_subkey, sizeof(sess->server_subkey));
}

ssize_t ss2022_udp_pack_client_packet(ss2022_udp_session_t *sess,
                                      const ss_addr_t *target,
                                      const uint8_t *payload,
                                      size_t payload_len,
                                      uint8_t *out_pkt,
                                      size_t out_cap) {
    if (!sess || !sess->node || !target || !out_pkt) {
        return -1;
    }
    const ss_node_t *node = sess->node;
    const uint8_t *final_upsk = node->psks[node->psk_count - 1];

    uint8_t addr_buf[270];
    int addr_len = ss_addr_encode_socks(target, addr_buf, sizeof(addr_buf));
    if (addr_len <= 0) {
        return -1;
    }

    /* Keep UDP padding modest so we never exceed path MTU */
    uint16_t pad_len = (payload_len < 512) ? ss_crypto_random_range(0, 32) : 0;
    uint64_t pkt_id = sess->next_packet_id++;

    static _Thread_local uint8_t body_plain[65536];
    size_t bpos = 0;

    if (node->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        /* XChaCha20-Poly1305 UDP: 24B random nonce || AEAD(session_id[8] || pkt_id[8] || type[1] || ts[8] || pad_len[2] || pad || addr || payload) */
        size_t body_len = 8 + 8 + 1 + 8 + 2 + (size_t)pad_len + (size_t)addr_len + payload_len;
        if (body_len > sizeof(body_plain) || out_cap < SS2022_XCHACHA_NONCE_LEN + body_len + SS2022_AEAD_TAG_LEN) {
            return -1;
        }
        ss_write_u64be(body_plain + bpos, sess->client_session_id); bpos += 8;
        ss_write_u64be(body_plain + bpos, pkt_id);                  bpos += 8;
        body_plain[bpos++] = SS2022_UDP_TYPE_CLIENT;
        ss_write_u64be(body_plain + bpos, ss_epoch_sec());          bpos += 8;
        ss_write_u16be(body_plain + bpos, pad_len);                 bpos += 2;
        if (pad_len > 0) {
            ss_crypto_random_bytes(body_plain + bpos, pad_len);
            bpos += pad_len;
        }
        memcpy(body_plain + bpos, addr_buf, (size_t)addr_len);      bpos += (size_t)addr_len;
        if (payload_len > 0 && payload) {
            memcpy(body_plain + bpos, payload, payload_len);
            bpos += payload_len;
        }

        ss_crypto_random_bytes(out_pkt, SS2022_XCHACHA_NONCE_LEN);
        if (ss_aead_oneshot_encrypt(node->cipher,
                                    final_upsk,
                                    node->key_len,
                                    out_pkt,
                                    SS2022_XCHACHA_NONCE_LEN,
                                    body_plain,
                                    bpos,
                                    out_pkt + SS2022_XCHACHA_NONCE_LEN) != 0) {
            return -1;
        }
        return (ssize_t)(SS2022_XCHACHA_NONCE_LEN + bpos + SS2022_AEAD_TAG_LEN);
    }

    /* AES-128/256-GCM UDP: AES-ECB(sep_hdr[16]) || [SIP023 EIH] || AES-GCM(nonce=sep_hdr[4..16], body) */
    uint8_t sep_plain[16];
    ss_write_u64be(sep_plain, sess->client_session_id);
    ss_write_u64be(sep_plain + 8, pkt_id);

    uint8_t eih_buf[SS2022_MAX_PSK_CHAIN * 16];
    size_t eih_len = 0;
    if (ss2022_build_udp_eih(node, sep_plain, eih_buf, &eih_len) != 0) {
        return -1;
    }

    size_t body_len = 1 + 8 + 2 + (size_t)pad_len + (size_t)addr_len + payload_len;
    if (body_len > sizeof(body_plain) || out_cap < 16 + eih_len + body_len + SS2022_AEAD_TAG_LEN) {
        return -1;
    }

    body_plain[bpos++] = SS2022_UDP_TYPE_CLIENT;
    ss_write_u64be(body_plain + bpos, ss_epoch_sec());     bpos += 8;
    ss_write_u16be(body_plain + bpos, pad_len);            bpos += 2;
    if (pad_len > 0) {
        ss_crypto_random_bytes(body_plain + bpos, pad_len);
        bpos += pad_len;
    }
    memcpy(body_plain + bpos, addr_buf, (size_t)addr_len); bpos += (size_t)addr_len;
    if (payload_len > 0 && payload) {
        memcpy(body_plain + bpos, payload, payload_len);
        bpos += payload_len;
    }

    /* Separate header is encrypted with psks[0] (iPSK0 or uPSK) */
    if (ss2022_aes_ecb_encrypt_block(node->psks[0], node->key_len, sep_plain, out_pkt) != 0) {
        return -1;
    }
    if (eih_len > 0) {
        memcpy(out_pkt + 16, eih_buf, eih_len);
    }
    if (ss_aead_oneshot_encrypt(node->cipher,
                                sess->client_subkey,
                                node->key_len,
                                sep_plain + 4,
                                12,
                                body_plain,
                                bpos,
                                out_pkt + 16 + eih_len) != 0) {
        return -1;
    }
    return (ssize_t)(16 + eih_len + bpos + SS2022_AEAD_TAG_LEN);
}

ssize_t ss2022_udp_unpack_server_packet(ss2022_udp_session_t *sess,
                                        const uint8_t *pkt,
                                        size_t pkt_len,
                                        ss_addr_t *out_src,
                                        uint8_t *out_payload,
                                        size_t out_cap) {
    if (!sess || !sess->node || !pkt || !out_src || !out_payload) {
        return -1;
    }
    const ss_node_t *node = sess->node;
    const uint8_t *final_upsk = node->psks[node->psk_count - 1];

    static _Thread_local uint8_t body_plain[65536];
    size_t plain_len = 0;
    uint64_t srv_session_id = 0;
    uint64_t pkt_id = 0;
    size_t hdr_pos = 0;
    uint8_t derived_subkey[32] = {0};
    bool has_derived_subkey = false;

    if (node->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        if (pkt_len < SS2022_XCHACHA_NONCE_LEN + SS2022_AEAD_TAG_LEN + 16 + 19) {
            return -1;
        }
        size_t c_and_t = pkt_len - SS2022_XCHACHA_NONCE_LEN;
        plain_len = c_and_t - SS2022_AEAD_TAG_LEN;
        if (plain_len > sizeof(body_plain)) {
            return -1;
        }
        if (ss_aead_oneshot_decrypt(node->cipher,
                                    final_upsk,
                                    node->key_len,
                                    pkt,
                                    SS2022_XCHACHA_NONCE_LEN,
                                    pkt + SS2022_XCHACHA_NONCE_LEN,
                                    c_and_t,
                                    body_plain) != 0) {
            return -1;
        }
        srv_session_id = ss_read_u64be(body_plain);
        pkt_id = ss_read_u64be(body_plain + 8);
        hdr_pos = 16;
    } else {
        if (pkt_len < 16 + SS2022_AEAD_TAG_LEN + 19) {
            return -1;
        }
        uint8_t sep_plain[16];
        if (ss2022_aes_ecb_decrypt_block(final_upsk, node->key_len, pkt, sep_plain) != 0) {
            return -1;
        }
        srv_session_id = ss_read_u64be(sep_plain);
        pkt_id = ss_read_u64be(sep_plain + 8);

        if (sess->has_server_session && sess->server_session_id == srv_session_id) {
            memcpy(derived_subkey, sess->server_subkey, node->key_len);
        } else {
            ss2022_derive_session_subkey(final_upsk, node->key_len, sep_plain, 8, derived_subkey);
            has_derived_subkey = true;
        }

        size_t c_and_t = pkt_len - 16;
        plain_len = c_and_t - SS2022_AEAD_TAG_LEN;
        if (plain_len > sizeof(body_plain)) {
            sodium_memzero(derived_subkey, sizeof(derived_subkey));
            return -1;
        }
        if (ss_aead_oneshot_decrypt(node->cipher,
                                    derived_subkey,
                                    node->key_len,
                                    sep_plain + 4,
                                    12,
                                    pkt + 16,
                                    c_and_t,
                                    body_plain) != 0) {
            sodium_memzero(derived_subkey, sizeof(derived_subkey));
            return -1;
        }
        hdr_pos = 0;
    }

    /* Validate full Server-to-Client header BEFORE mutating session state or replay window! */
    if (plain_len < hdr_pos + 1 + 8 + 8 + 2) {
        sodium_memzero(derived_subkey, sizeof(derived_subkey));
        return -1;
    }
    uint8_t msg_type = body_plain[hdr_pos++];
    uint64_t srv_ts = ss_read_u64be(body_plain + hdr_pos);           hdr_pos += 8;
    uint64_t echoed_client_sid = ss_read_u64be(body_plain + hdr_pos); hdr_pos += 8;
    uint16_t pad_len = ss_read_u16be(body_plain + hdr_pos);          hdr_pos += 2;

    if (msg_type != SS2022_UDP_TYPE_SERVER ||
        echoed_client_sid != sess->client_session_id ||
        !ss2022_validate_timestamp(srv_ts, ss_epoch_sec()) ||
        plain_len < hdr_pos + (size_t)pad_len) {
        sodium_memzero(derived_subkey, sizeof(derived_subkey));
        return -1;
    }
    hdr_pos += (size_t)pad_len;

    ss_addr_t parsed_src;
    int addr_consumed = ss_addr_decode_socks(&parsed_src, body_plain + hdr_pos, plain_len - hdr_pos);
    if (addr_consumed <= 0) {
        sodium_memzero(derived_subkey, sizeof(derived_subkey));
        return -1;
    }
    hdr_pos += (size_t)addr_consumed;

    size_t data_len = plain_len - hdr_pos;
    if (data_len > out_cap) {
        sodium_memzero(derived_subkey, sizeof(derived_subkey));
        return -1;
    }

    /* Commit server session state and check replay window only after all header checks pass */
    if (!sess->has_server_session || sess->server_session_id != srv_session_id) {
        sess->has_server_session = true;
        sess->server_session_id = srv_session_id;
        if (has_derived_subkey) {
            memcpy(sess->server_subkey, derived_subkey, node->key_len);
        }
        ss_replay_window_init(&sess->server_replay);
    }
    sodium_memzero(derived_subkey, sizeof(derived_subkey));

    if (!ss_replay_window_accept(&sess->server_replay, pkt_id)) {
        return -1;
    }

    *out_src = parsed_src;
    if (data_len > 0) {
        memcpy(out_payload, body_plain + hdr_pos, data_len);
    }
    return (ssize_t)data_len;
}
