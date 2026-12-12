#ifndef SS2022_INBOUND_H
#define SS2022_INBOUND_H

#include "net/outbound.h"

typedef struct ss_inbound_server ss_inbound_server_t;

ss_inbound_server_t *ss_inbound_start(ss_app_ctx_t *app, char *err, size_t err_len);
void ss_inbound_stop(ss_inbound_server_t *srv);
void ss_inbound_reset_connections(ss_inbound_server_t *srv);

typedef struct {
    bool is_head;
    bool client_wants_close;
    bool req_chunked;
    int64_t req_content_length;
} ss_http_req_info_t;

/* Internal shared SOCKS5 + HTTP/HTTPS/PAC connection handler used by mixed & socks5 listeners */
void ss_inbound_accept_client(ss_app_ctx_t *app, int client_fd, bool socks5_only);
int  ss_inbound_handle_http_header(ss_app_ctx_t *app,
                                   ss_buf_t *rx_buf,
                                   ss_buf_t *tx_buf,
                                   ss_addr_t *out_target,
                                   ss_buf_t *out_initial_payload,
                                   bool *out_close_after_tx,
                                   ss_http_req_info_t *out_req_info);

#endif /* SS2022_INBOUND_H */
