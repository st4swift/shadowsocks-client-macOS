#ifndef SS2022_PROTOCOL_TCP_H
#define SS2022_PROTOCOL_TCP_H

#include "crypto/crypto_2022.h"

typedef enum {
    SS2022_TCP_RX_WAIT_RESP_HDR = 0,
    SS2022_TCP_RX_WAIT_FIRST_PAYLOAD,
    SS2022_TCP_RX_WAIT_CHUNK_LEN,
    SS2022_TCP_RX_WAIT_CHUNK_PAYLOAD,
    SS2022_TCP_RX_ERROR,
} ss2022_tcp_rx_state_t;

typedef struct {
    const ss_node_t *node;
    bool handshake_sent;
    uint8_t req_salt[32];
    uint8_t resp_salt[32];
    ss_aead_ctx_t tx_aead;
    ss_aead_ctx_t rx_aead;
    ss2022_tcp_rx_state_t rx_state;
    uint16_t pending_chunk_len;
} ss2022_tcp_stream_t;

int  ss2022_tcp_stream_init(ss2022_tcp_stream_t *st, const ss_node_t *node);
void ss2022_tcp_stream_free(ss2022_tcp_stream_t *st);

/* Builds SIP022 (+ SIP023 EIH) request header and packs up to initial_len bytes into the variable-length header,
   returning how many bytes of initial_payload were consumed (remaining bytes can be sent via encrypt_chunks). */
ssize_t ss2022_tcp_pack_client_handshake(ss2022_tcp_stream_t *st,
                                         const ss_addr_t *target,
                                         const uint8_t *initial_payload,
                                         size_t initial_len,
                                         ss_buf_t *wire_out);

/* Encrypts arbitrary-length application data into SIP022 length+payload AEAD chunks (max 65535B per chunk) */
int  ss2022_tcp_encrypt_chunks(ss2022_tcp_stream_t *st,
                               const uint8_t *plain,
                               size_t plain_len,
                               ss_buf_t *wire_out);

/* Consumes encrypted bytes from wire_in, verifies server response header (type==1, |now-ts|<=30s, echoed req_salt),
   and appends decrypted plaintext to plain_out. Returns 0 on success (including need-more-data), -1 on auth/proto error. */
int  ss2022_tcp_decrypt_feed(ss2022_tcp_stream_t *st,
                             ss_buf_t *wire_in,
                             ss_buf_t *plain_out);

#endif /* SS2022_PROTOCOL_TCP_H */
