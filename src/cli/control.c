#include "cli/control.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static void handle_control_command(ss_daemon_t *d, const char *cmd_line, ss_buf_t *resp) {
    char buf[512];
    snprintf(buf, sizeof(buf), "%s", cmd_line);
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r' || buf[len - 1] == ' ')) {
        buf[--len] = '\0';
    }

    char *save = NULL;
    char *verb = strtok_r(buf, " \t", &save);
    if (!verb) {
        const char *msg = "ERR empty command\n";
        ss_buf_append(resp, msg, strlen(msg));
        return;
    }

    if (strcasecmp(verb, "PING") == 0) {
        const char *msg = "PONG\n";
        ss_buf_append(resp, msg, strlen(msg));
        return;
    }

    if (strcasecmp(verb, "STATUS") == 0) {
        const ss_node_t *node = ss_config_active_node(d->app.cfg);
        uint64_t up_sec = ss_epoch_sec() - d->started_epoch_sec;
        char out[1536];
        snprintf(out, sizeof(out),
                 "Status:         RUNNING (pid=%d, uptime=%llus)\n"
                 "Active Node:    [%zu] %s (%s:%u)\n"
                 "Cipher:         %s (SIP023 keys=%zu)\n"
                 "Local Ports:    Mixed=%s:%u (SOCKS5/HTTP/HTTPS/PAC), SOCKS5=%s:%u\n"
                 "Routing Mode:   %s (custom rules=%zu)\n"
                 "System Proxy:   %s\n"
                 "TUN Interface:  %s\n"
                 "Traffic:        active_tunnels=%llu, total_conns=%llu, tx=%llu B, rx=%llu B\n",
                 (int)getpid(),
                 (unsigned long long)up_sec,
                 d->app.cfg->active_node,
                 node ? node->name : "none",
                 node ? node->server : "-",
                 node ? node->server_port : 0,
                 node ? node->method : "-",
                 node ? node->psk_count : 0,
                 d->app.cfg->allow_lan ? "0.0.0.0" : "127.0.0.1",
                 d->app.cfg->mixed_port,
                 d->app.cfg->allow_lan ? "0.0.0.0" : "127.0.0.1",
                 d->app.cfg->socks_port,
                 ss_mode_to_name(d->app.router->mode),
                 d->app.router->rule_count,
                 d->sysproxy_active ? (d->sysproxy_is_pac ? "ON (PAC)" : "ON (HTTP+HTTPS+SOCKS5+launchctl)") : "OFF",
                 d->utun ? ss_utun_ifname(d->utun) : "OFF",
                 (unsigned long long)d->app.active_tcp_tunnels,
                 (unsigned long long)d->app.total_tcp_connections,
                 (unsigned long long)d->app.bytes_tx,
                 (unsigned long long)d->app.bytes_rx);
        ss_buf_append(resp, out, strlen(out));
        return;
    }

    if (strcasecmp(verb, "STOP") == 0) {
        const char *msg = "OK stopping ss2022 daemon\n";
        ss_buf_append(resp, msg, strlen(msg));
        ss_loop_stop(d->app.loop);
        return;
    }

    if (strcasecmp(verb, "MODE") == 0) {
        char *arg = strtok_r(NULL, " \t", &save);
        ss_route_mode_t m;
        if (!arg || ss_mode_from_name(arg, &m) != 0) {
            const char *msg = "ERR usage: MODE <global|rule|pac|direct>\n";
            ss_buf_append(resp, msg, strlen(msg));
            return;
        }
        d->app.cfg->mode = m;
        ss_router_set_mode(d->app.router, m);
        if (d->sysproxy_active) {
            bool want_pac = (m == SS_MODE_PAC);
            if (want_pac != d->sysproxy_is_pac) {
                ss_sysproxy_enable(d->app.cfg, want_pac);
                d->sysproxy_is_pac = want_pac;
            }
        }
        char out[128];
        snprintf(out, sizeof(out), "OK routing mode switched to '%s'\n", ss_mode_to_name(m));
        ss_buf_append(resp, out, strlen(out));
        return;
    }

    if (strcasecmp(verb, "PROXY") == 0) {
        char *arg = strtok_r(NULL, " \t", &save);
        if (!arg) {
            const char *msg = "ERR usage: PROXY <on|off|pac>\n";
            ss_buf_append(resp, msg, strlen(msg));
            return;
        }
        if (strcasecmp(arg, "off") == 0) {
            ss_sysproxy_restore(d->app.cfg, true, d->utun == NULL);
            d->sysproxy_active = false;
            d->sysproxy_is_pac = false;
            const char *msg = "OK macOS system proxy restored/disabled\n";
            ss_buf_append(resp, msg, strlen(msg));
            return;
        }
        bool pac = (strcasecmp(arg, "pac") == 0);
        if (!pac && strcasecmp(arg, "on") != 0 && strcasecmp(arg, "global") != 0) {
            const char *msg = "ERR usage: PROXY <on|off|pac>\n";
            ss_buf_append(resp, msg, strlen(msg));
            return;
        }
        if (ss_sysproxy_enable(d->app.cfg, pac) == 0) {
            d->sysproxy_active = true;
            d->sysproxy_is_pac = pac;
            const char *msg = pac ? "OK macOS PAC proxy enabled\n"
                                  : "OK macOS system proxy (HTTP/HTTPS/SOCKS5 + launchctl env) enabled\n";
            ss_buf_append(resp, msg, strlen(msg));
        } else {
            const char *msg = "ERR failed to configure macOS system proxy via networksetup\n";
            ss_buf_append(resp, msg, strlen(msg));
        }
        return;
    }

    if (strcasecmp(verb, "TUN") == 0) {
        char *arg = strtok_r(NULL, " \t", &save);
        if (!arg) {
            const char *msg = "ERR usage: TUN <on|off>\n";
            ss_buf_append(resp, msg, strlen(msg));
            return;
        }
        if (strcasecmp(arg, "off") == 0) {
            if (d->utun) {
                ss_utun_stop(d->utun);
                d->utun = NULL;
            }
            const char *msg = "OK TUN disabled and routes/DNS restored\n";
            ss_buf_append(resp, msg, strlen(msg));
            return;
        }
        if (strcasecmp(arg, "on") == 0) {
            if (d->utun) {
                char out[128];
                snprintf(out, sizeof(out), "OK TUN already active on %s\n", ss_utun_ifname(d->utun));
                ss_buf_append(resp, out, strlen(out));
                return;
            }
            char err[256] = {0};
            d->utun = ss_utun_start(&d->app, d->fakedns, err, sizeof(err));
            if (!d->utun) {
                char out[320];
                snprintf(out, sizeof(out), "ERR %s\n", err[0] ? err : "failed to start utun");
                ss_buf_append(resp, out, strlen(out));
                return;
            }
            char out[128];
            snprintf(out, sizeof(out), "OK TUN active on %s (Fake-IP DNS 198.18.0.1:53)\n", ss_utun_ifname(d->utun));
            ss_buf_append(resp, out, strlen(out));
            return;
        }
    }

    if (strcasecmp(verb, "NODE") == 0) {
        char *sub = strtok_r(NULL, " \t", &save);
        if (!sub || strcasecmp(sub, "list") == 0) {
            for (size_t i = 0; i < d->app.cfg->node_count; i++) {
                const ss_node_t *n = &d->app.cfg->nodes[i];
                char line[384];
                snprintf(line, sizeof(line), "%c [%zu] %s -> %s:%u (%s, keys=%zu)\n",
                         (i == d->app.cfg->active_node) ? '*' : ' ',
                         i, n->name, n->server, n->server_port, n->method, n->psk_count);
                ss_buf_append(resp, line, strlen(line));
            }
            return;
        }
        if (strcasecmp(sub, "use") == 0) {
            char *target = strtok_r(NULL, "", &save);
            if (!target || !target[0]) {
                const char *msg = "ERR usage: NODE use <index|name>\n";
                ss_buf_append(resp, msg, strlen(msg));
                return;
            }
            while (*target == ' ') target++;
            ssize_t found = -1;
            char *endp = NULL;
            long idx = strtol(target, &endp, 10);
            if (endp && *endp == '\0' && idx >= 0 && (size_t)idx < d->app.cfg->node_count) {
                found = idx;
            } else {
                for (size_t i = 0; i < d->app.cfg->node_count; i++) {
                    if (strcasecmp(d->app.cfg->nodes[i].name, target) == 0) {
                        found = (ssize_t)i;
                        break;
                    }
                }
            }
            if (found < 0) {
                const char *msg = "ERR node not found\n";
                ss_buf_append(resp, msg, strlen(msg));
                return;
            }
            d->app.cfg->active_node = (size_t)found;
            const ss_node_t *n = ss_config_active_node(d->app.cfg);
            ss_router_update_server(d->app.router, n);
            char out[256];
            snprintf(out, sizeof(out), "OK switched active node to [%zu] %s (%s:%u)\n",
                     (size_t)found, n->name, n->server, n->server_port);
            ss_buf_append(resp, out, strlen(out));
            return;
        }
    }

    const char *msg = "ERR unknown control command\n";
    ss_buf_append(resp, msg, strlen(msg));
}

static void ctrl_accept_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    ss_daemon_t *d = (ss_daemon_t *)w->arg;

    while (1) {
        int cfd = accept(d->ctrl_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        ss_set_cloexec(cfd);
        ss_set_nosigpipe(cfd);
        /* On macOS/BSD, accept() inherits O_NONBLOCK from ctrl_fd; clear O_NONBLOCK so SO_RCVTIMEO works! */
        int fl = fcntl(cfd, F_GETFL, 0);
        if (fl >= 0) {
            fcntl(cfd, F_SETFL, fl & ~O_NONBLOCK);
        }

        /* Control requests are local single-line IPC commands; read & reply synchronously with short timeout */
        struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        char cmd[512];
        ssize_t n = recv(cfd, cmd, sizeof(cmd) - 1, 0);
        if (n > 0) {
            cmd[n] = '\0';
            ss_buf_t resp;
            ss_buf_init(&resp, 1024);
            handle_control_command(d, cmd, &resp);
            if (ss_buf_readable(&resp) > 0) {
                send(cfd, ss_buf_read_ptr(&resp), ss_buf_readable(&resp), 0);
            }
            ss_buf_free(&resp);
        }
        close(cfd);
    }
}

int ss_daemon_control_start(ss_daemon_t *d, char *err, size_t err_len) {
    if (!d) return -1;
    ss_config_ensure_state_dir(d->app.cfg);

    snprintf(d->ctrl_sock_path, sizeof(d->ctrl_sock_path), "%s/control.sock", d->app.cfg->state_dir);
    snprintf(d->pid_file_path, sizeof(d->pid_file_path), "%s/ss2022.pid", d->app.cfg->state_dir);

    struct sockaddr_un sun;
    if (strlen(d->ctrl_sock_path) >= sizeof(sun.sun_path)) {
        if (err) snprintf(err, err_len, "control.sock path too long: %s", d->ctrl_sock_path);
        return -1;
    }

    /* Check if another live daemon already owns control.sock */
    char pong[64];
    if (ss_control_client_request(d->app.cfg->state_dir, "PING\n", pong, sizeof(pong)) == 0 &&
        strncmp(pong, "PONG", 4) == 0) {
        if (err) snprintf(err, err_len, "ss2022 daemon is already running (control socket %s active)", d->ctrl_sock_path);
        return -1;
    }

    unlink(d->ctrl_sock_path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        if (err) snprintf(err, err_len, "socket(AF_UNIX) failed: %s", strerror(errno));
        return -1;
    }
    ss_set_cloexec(fd);
    ss_set_nonblocking(fd);

    memset(&sun, 0, sizeof(sun));
    sun.sun_len = sizeof(sun);
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", d->ctrl_sock_path);

    if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0 || listen(fd, 16) < 0) {
        if (err) snprintf(err, err_len, "bind/listen(%s) failed: %s", d->ctrl_sock_path, strerror(errno));
        close(fd);
        return -1;
    }
    /* Allow non-root CLI status/mode queries even when daemon was started under sudo for --tun */
    chmod(d->ctrl_sock_path, 0666);

    d->ctrl_fd = fd;
    ss_io_start(d->app.loop, &d->ctrl_io, fd, SS_EV_READ, ctrl_accept_cb, d);

    FILE *pf = fopen(d->pid_file_path, "w");
    if (pf) {
        fprintf(pf, "%d\n", (int)getpid());
        fclose(pf);
    }
    return 0;
}

void ss_daemon_control_stop(ss_daemon_t *d) {
    if (!d) return;
    if (d->ctrl_fd >= 0) {
        ss_io_stop(d->app.loop, &d->ctrl_io);
        close(d->ctrl_fd);
        d->ctrl_fd = -1;
    }
    if (d->ctrl_sock_path[0]) {
        unlink(d->ctrl_sock_path);
    }
    if (d->pid_file_path[0]) {
        unlink(d->pid_file_path);
    }
}

int ss_control_client_request(const char *state_dir,
                              const char *cmd,
                              char *out_resp,
                              size_t resp_cap) {
    if (!state_dir || !cmd) return -1;
    if (out_resp && resp_cap > 0) out_resp[0] = '\0';

    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_len = sizeof(sun);
    sun.sun_family = AF_UNIX;
    int plen = snprintf(sun.sun_path, sizeof(sun.sun_path), "%s/control.sock", state_dir);
    if (plen <= 0 || (size_t)plen >= sizeof(sun.sun_path)) {
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
        close(fd);
        return -1;
    }

    size_t clen = strlen(cmd);
    if (send(fd, cmd, clen, 0) != (ssize_t)clen) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (out_resp && total + 1 < resp_cap) {
        ssize_t n = recv(fd, out_resp + total, resp_cap - 1 - total, 0);
        if (n > 0) {
            total += (size_t)n;
        } else {
            break;
        }
    }
    if (out_resp && resp_cap > 0) {
        out_resp[total] = '\0';
    }
    close(fd);
    return 0;
}
