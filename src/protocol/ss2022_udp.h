#ifndef SS2022_PROTOCOL_UDP_H
#define SS2022_PROTOCOL_UDP_H

#include "crypto/crypto_2022.h"

typedef struct {
    const ss_node_t *node;
    uint64_t client_session_id;
    uint64_t next_packet_id;
    uint8_t client_subkey[32];

    bool has_server_session;
    uint64_t server_session_id;
    uint8_t server_subkey[32];
    ss_replay_window_t server_replay;
} ss2022_udp_session_t;

int  ss2022_udp_session_init(ss2022_udp_session_t *sess, const ss_node_t *node);
void ss2022_udp_session_free(ss2022_udp_session_t *sess);

/* Encapsulates a client UDP datagram for target into out_pkt (returns wire packet length or -1) */
ssize_t ss2022_udp_pack_client_packet(ss2022_udp_session_t *sess,
                                      const ss_addr_t *target,
                                      const uint8_t *payload,
                                      size_t payload_len,
                                      uint8_t *out_pkt,
                                      size_t out_cap);

/* Decrypts & validates a server UDP datagram (anti-replay, +-30s timestamp, client_session_id match),
   extracting source address into out_src and payload into out_payload (returns payload length or -1). */
ssize_t ss2022_udp_unpack_server_packet(ss2022_udp_session_t *sess,
                                        const uint8_t *pkt,
                                        size_t pkt_len,
                                        ss_addr_t *out_src,
                                        uint8_t *out_payload,
                                        size_t out_cap);

#endif /* SS2022_PROTOCOL_UDP_H */
