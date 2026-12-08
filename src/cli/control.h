#ifndef SS2022_CLI_CONTROL_H
#define SS2022_CLI_CONTROL_H

#include "inbound/inbound.h"
#include "macos/sysproxy.h"
#include "tun/utun.h"

typedef struct {
    ss_app_ctx_t app;
    ss_inbound_server_t *inbound;
    ss_fakedns_t *fakedns;
    ss_utun_t *utun;

    bool sysproxy_active;
    bool sysproxy_is_pac;
    uint64_t started_epoch_sec;

    int ctrl_fd;
    ss_io_t ctrl_io;
    char ctrl_sock_path[600];
    char pid_file_path[600];
} ss_daemon_t;

int  ss_daemon_control_start(ss_daemon_t *d, char *err, size_t err_len);
void ss_daemon_control_stop(ss_daemon_t *d);

/* Sends a command line over <state_dir>/control.sock and prints/captures response */
int  ss_control_client_request(const char *state_dir,
                               const char *cmd,
                               char *out_resp,
                               size_t resp_cap);

#endif /* SS2022_CLI_CONTROL_H */
