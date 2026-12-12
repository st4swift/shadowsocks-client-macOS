#include "cli/control.h"
#include "crypto/crypto_2022.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static void print_usage(const char *prog) {
    printf(
        "ss2022 v%s - Native macOS Shadowsocks 2022 (SIP022 + SIP023) Client in C\n\n"
        "Usage:\n"
        "  %s run    [-c config.json] [options]       Run proxy in foreground (Ctrl+C auto-restores macOS proxy)\n"
        "  %s start  [-c config.json] [options]       Start background daemon\n"
        "  %s stop   [--state-dir dir]                Stop daemon and restore macOS proxy/DNS/routes\n"
        "  %s status [--state-dir dir]                Show live daemon, proxy, TUN, and traffic status\n"
        "  %s proxy  <on|off|pac>                     Live-enable or restore macOS System Proxy + launchctl env\n"
        "  %s tun    <on|off>                         Live-toggle macOS utun transparent proxy (requires sudo)\n"
        "  %s mode   <global|rule|pac|direct>         Live-switch routing/split-tunnel mode\n"
        "  %s node   <list|use> [index|name]          List or hot-switch active remote Shadowsocks 2022 server\n"
        "  %s import <ss://...> [-c config.json]      Import SIP002/SIP022 ss:// URI into config.json\n"
        "  %s keygen [method]                         Generate random Base64 PSK for Shadowsocks 2022\n"
        "  %s test   [url] [-c config.json]           Test SOCKS5 & HTTP CONNECT to Google, Gemini & Antigravity\n"
        "  %s launch <Antigravity|Gemini|App> [-r]    Launch (or --restart) macOS App with grpc/http/socks proxy env\n"
        "  %s service <install|uninstall> [-c cfg]    Install/remove macOS launchd login auto-start agent\n\n"
        "Options for run / start / launch:\n"
        "  -c, --config <path>        Path to JSON config (default: ./config.json or ~/.ss2022/config.json)\n"
        "  -s, --server <host>        Remote SS-2022 server IPv4, IPv6, or domain\n"
        "  -p, --server-port <port>   Remote SS-2022 server port\n"
        "  -m, --method <cipher>      2022-blake3-aes-128-gcm | 2022-blake3-aes-256-gcm | 2022-blake3-chacha20-poly1305\n"
        "  -k, --password <b64_psk>   Base64 PSK (or colon-separated iPSK:uPSK for SIP023 multi-user)\n"
        "  -u, --uri <ss://...>       Use ss:// URI directly without config file\n"
        "  -l, --mixed-port <port>    Local Mixed (SOCKS5+HTTP+HTTPS+PAC) port (default: 7890)\n"
        "  -S, --socks-port <port>    Dedicated SOCKS5 (TCP+UDP ASSOCIATE) port (default: 1080, 0=off)\n"
        "  -r, --restart              (launch) Quit running target .app processes first so proxy --env takes effect\n"
        "      --new                  (launch) Open a new instance of the target .app\n"
        "      --system-proxy         Automatically enable macOS System Proxy (HTTP/HTTPS/SOCKS5 + launchctl)\n"
        "      --pac                  Enable macOS System Proxy in PAC mode\n"
        "      --tun                  Enable macOS utun transparent TUN + Fake-IP DNS (run with sudo)\n"
        "      --mode <mode>          Initial routing mode: global | rule | pac | direct\n"
        "      --allow-lan            Bind local ports on 0.0.0.0 / :: instead of 127.0.0.1 / ::1\n"
        "      --state-dir <dir>      State/socket/log directory (default: ~/.ss2022)\n"
        "  -v, --verbose              Enable debug logging\n"
        "  -V, --version              Show version information\n"
        "  -h, --help                 Show this help message\n",
        SS2022_VERSION,
        prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog);
}

static void on_daemon_signal(ss_loop_t *loop, int signo, void *arg) {
    (void)arg;
    LOG_INFO("Received signal %d, shutting down cleanly and restoring macOS network state...", signo);
    ss_loop_stop(loop);
}

static bool resolve_default_config_path(const ss_config_t *cfg, char *out, size_t cap) {
    struct stat st;
    if (stat("./config.json", &st) == 0 && S_ISREG(st.st_mode)) {
        snprintf(out, cap, "./config.json");
        return true;
    }
    char candidate[600];
    snprintf(candidate, sizeof(candidate), "%s/config.json", cfg->state_dir);
    if (stat(candidate, &st) == 0 && S_ISREG(st.st_mode)) {
        snprintf(out, cap, "%s", candidate);
        return true;
    }
    return false;
}

static int run_daemon_instance(ss_config_t *cfg, bool daemonize, bool verbose) {
    if (ss_crypto_global_init() != 0) {
        fprintf(stderr, "Fatal: libsodium initialization failed\n");
        return 1;
    }
    if (ss_config_ensure_state_dir(cfg) != 0) {
        fprintf(stderr, "Fatal: failed to create state dir '%s'\n", cfg->state_dir);
        return 1;
    }

    if (cfg->enable_tun && getuid() != 0) {
        fprintf(stderr, "Error: --tun requires root privileges on macOS. Re-run with:\n  sudo ss2022 %s ...\n",
                daemonize ? "start" : "run");
        return 1;
    }

    char log_path[600] = {0};
    if (daemonize) {
        snprintf(log_path, sizeof(log_path), "%s/ss2022.log", cfg->state_dir);
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            return 1;
        }
        if (pid > 0) {
            /* Parent: wait up to 2.5s for child daemon control socket to answer STATUS */
            for (int attempt = 0; attempt < 25; attempt++) {
                usleep(100000);
                char status_buf[1536];
                if (ss_control_client_request(cfg->state_dir, "STATUS\n", status_buf, sizeof(status_buf)) == 0 &&
                    status_buf[0] != '\0') {
                    printf("%s", status_buf);
                    return 0;
                }
            }
            fprintf(stderr, "Error: daemon failed to start; check %s/ss2022.log\n", cfg->state_dir);
            return 1;
        }
        setsid();
        int null_fd = open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            dup2(null_fd, STDIN_FILENO);
            dup2(null_fd, STDOUT_FILENO);
            dup2(null_fd, STDERR_FILENO);
            if (null_fd > 2) close(null_fd);
        }
    }

    ss_log_init(verbose ? SS_LOG_DEBUG : SS_LOG_INFO, daemonize ? log_path : NULL);

    ss_daemon_t d;
    memset(&d, 0, sizeof(d));
    d.ctrl_fd = -1;
    d.started_epoch_sec = ss_epoch_sec();

    ss_router_t router;
    ss_router_init(&router, cfg);

    d.app.loop = ss_loop_create();
    d.app.cfg = cfg;
    d.app.router = &router;
    if (!d.app.loop) {
        LOG_ERROR("Failed to create kqueue event loop");
        return 1;
    }

    ss_loop_on_signal(d.app.loop, SIGINT, on_daemon_signal, &d);
    ss_loop_on_signal(d.app.loop, SIGTERM, on_daemon_signal, &d);

    char err[256] = {0};
    if (ss_daemon_control_start(&d, err, sizeof(err)) != 0) {
        LOG_ERROR("%s", err);
        ss_loop_destroy(d.app.loop);
        return 1;
    }

    d.fakedns = ss_fakedns_create(&router);
    d.inbound = ss_inbound_start(&d.app, err, sizeof(err));
    if (!d.inbound) {
        LOG_ERROR("%s", err);
        ss_daemon_control_stop(&d);
        ss_fakedns_destroy(d.fakedns);
        ss_loop_destroy(d.app.loop);
        return 1;
    }

    if (cfg->enable_tun) {
        d.utun = ss_utun_start(&d.app, d.fakedns, err, sizeof(err));
        if (!d.utun) {
            LOG_ERROR("Failed to start TUN: %s", err);
            ss_inbound_stop(d.inbound);
            ss_daemon_control_stop(&d);
            ss_fakedns_destroy(d.fakedns);
            ss_loop_destroy(d.app.loop);
            return 1;
        }
    }

    if (cfg->system_proxy) {
        bool pac = cfg->system_proxy_pac || (cfg->mode == SS_MODE_PAC);
        if (ss_sysproxy_enable(cfg, pac) == 0) {
            d.sysproxy_active = true;
            d.sysproxy_is_pac = pac;
        } else {
            LOG_WARN("Failed to enable macOS system proxy automatically; local ports remain ready");
        }
    }

    const ss_node_t *active = ss_config_active_node(cfg);
    LOG_INFO("ss2022 ready -> remote [%s] %s:%u (%s), mode=%s, sysproxy=%s, tun=%s",
             active->name, active->server, active->server_port, active->method,
             ss_mode_to_name(cfg->mode),
             d.sysproxy_active ? (d.sysproxy_is_pac ? "pac" : "on") : "off",
             d.utun ? ss_utun_ifname(d.utun) : "off");

    ss_loop_run(d.app.loop);

    /* Orderly teardown: restore macOS routes/DNS/system-proxy first so OS never points at closed ports */
    if (d.utun) {
        ss_utun_stop(d.utun);
        d.utun = NULL;
    }
    if (d.sysproxy_active) {
        ss_sysproxy_restore(cfg, true, true);
        d.sysproxy_active = false;
    }
    ss_inbound_stop(d.inbound);
    ss_daemon_control_stop(&d);
    ss_fakedns_destroy(d.fakedns);
    ss_loop_destroy(d.app.loop);
    LOG_INFO("ss2022 stopped cleanly.");
    ss_log_close();
    return 0;
}

static int cmd_keygen(const char *method_opt) {
    if (ss_crypto_global_init() != 0) return 1;
    const char *method = (method_opt && method_opt[0]) ? method_opt : "2022-blake3-aes-256-gcm";
    size_t key_len = 0, salt_len = 0;
    if (ss_cipher_from_name(method, &key_len, &salt_len) == SS_CIPHER_NONE) {
        fprintf(stderr, "Unsupported cipher '%s'. Choose one of:\n"
                        "  2022-blake3-aes-128-gcm\n"
                        "  2022-blake3-aes-256-gcm\n"
                        "  2022-blake3-chacha20-poly1305\n", method);
        return 1;
    }
    uint8_t raw[32];
    char b64[64];
    ss_crypto_random_bytes(raw, key_len);
    ss_base64_encode(raw, key_len, b64, sizeof(b64));
    printf("%s\n", b64);
    return 0;
}

static int probe_one_curl(const char *label, const char *proxy_arg, const char *url) {
    printf("  %-42s -> ", label);
    fflush(stdout);

    uint64_t t0 = ss_now_ms();
    int pipefd[2];
    if (pipe(pipefd) < 0) return -1;

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, pipefd[1], STDOUT_FILENO);
    int devnull = open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
        posix_spawn_file_actions_adddup2(&fa, devnull, STDERR_FILENO);
    }

    char *argv[] = {"/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
                    "--max-time", "10", "-x", (char *)proxy_arg, (char *)url, NULL};
    pid_t pid = 0;
    int rc = posix_spawn(&pid, "/usr/bin/curl", &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(pipefd[1]);
    if (devnull >= 0) close(devnull);

    if (rc != 0) {
        close(pipefd[0]);
        printf("FAIL (spawn curl)\n");
        return -1;
    }
    char code[32] = {0};
    ssize_t n = read(pipefd[0], code, sizeof(code) - 1);
    if (n > 0) code[n] = '\0';
    close(pipefd[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    uint64_t dt = ss_now_ms() - t0;

    int http_code = atoi(code);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0 && http_code >= 200 && http_code < 500) {
        printf("OK (HTTP %d, %llums)\n", http_code, (unsigned long long)dt);
        return 0;
    }
    printf("FAIL (curl exit=%d, HTTP=%s, %llums)\n",
           WIFEXITED(status) ? WEXITSTATUS(status) : -1, code[0] ? code : "000", (unsigned long long)dt);
    return -1;
}

static int cmd_test(const ss_config_t *cfg, const char *custom_url) {
    char socks_url[64], http_url[64];
    uint16_t sp = (cfg->socks_port > 0) ? cfg->socks_port : cfg->mixed_port;
    snprintf(socks_url, sizeof(socks_url), "socks5h://127.0.0.1:%u", sp);
    snprintf(http_url, sizeof(http_url), "http://127.0.0.1:%u", cfg->mixed_port);

    printf("Testing Shadowsocks 2022 proxy connectivity (HTTP/HTTPS=127.0.0.1:%u, SOCKS5=127.0.0.1:%u)...\n",
           cfg->mixed_port, sp);

    int fails = 0;
    if (custom_url && custom_url[0]) {
        if (probe_one_curl("SOCKS5h custom target", socks_url, custom_url) != 0) fails++;
        if (probe_one_curl("HTTP CONNECT custom target", http_url, custom_url) != 0) fails++;
    } else {
        if (probe_one_curl("SOCKS5h -> www.google.com/generate_204", socks_url, "https://www.google.com/generate_204") != 0) fails++;
        if (probe_one_curl("HTTPS   -> gemini.google.com", http_url, "https://gemini.google.com") != 0) fails++;
        if (probe_one_curl("HTTPS   -> antigravity.google", http_url, "https://antigravity.google") != 0) fails++;
    }
    return (fails == 0) ? 0 : 1;
}

static int cmd_service(const ss_config_t *cfg, const char *action, bool with_sysproxy) {
    const char *home = getenv("HOME");
    if (!home || !home[0]) {
        fprintf(stderr, "Error: HOME not set\n");
        return 1;
    }
    char agents_dir[512], plist_path[600];
    snprintf(agents_dir, sizeof(agents_dir), "%s/Library/LaunchAgents", home);
    mkdir(agents_dir, 0755);
    snprintf(plist_path, sizeof(plist_path), "%s/com.carbon.ss2022.plist", agents_dir);

    if (strcasecmp(action, "uninstall") == 0) {
        char *u_argv[] = {"/bin/launchctl", "unload", plist_path, NULL};
        pid_t pid = 0;
        if (posix_spawn(&pid, "/bin/launchctl", NULL, NULL, u_argv, environ) == 0) {
            waitpid(pid, NULL, 0);
        }
        unlink(plist_path);
        printf("Removed launchd agent %s\n", plist_path);
        return 0;
    }

    if (strcasecmp(action, "install") != 0) {
        fprintf(stderr, "Usage: ss2022 service <install|uninstall> [-c config.json] [--system-proxy]\n");
        return 1;
    }

    char exe_buf[PATH_MAX], exe_real[PATH_MAX], cfg_real[PATH_MAX];
    uint32_t elen = sizeof(exe_buf);
    if (_NSGetExecutablePath(exe_buf, &elen) != 0 || !realpath(exe_buf, exe_real)) {
        fprintf(stderr, "Error: could not resolve ss2022 executable path\n");
        return 1;
    }
    const char *cfg_in = cfg->config_path[0] ? cfg->config_path : "./config.json";
    if (!realpath(cfg_in, cfg_real)) {
        fprintf(stderr, "Error: config file '%s' does not exist\n", cfg_in);
        return 1;
    }

    ss_config_ensure_state_dir(cfg);
    FILE *fp = fopen(plist_path, "w");
    if (!fp) {
        perror("fopen plist");
        return 1;
    }
    fprintf(fp,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\">\n"
            "<dict>\n"
            "  <key>Label</key>\n"
            "  <string>com.carbon.ss2022</string>\n"
            "  <key>ProgramArguments</key>\n"
            "  <array>\n"
            "    <string>%s</string>\n"
            "    <string>run</string>\n"
            "    <string>-c</string>\n"
            "    <string>%s</string>\n"
            "%s"
            "  </array>\n"
            "  <key>RunAtLoad</key>\n"
            "  <true/>\n"
            "  <key>KeepAlive</key>\n"
            "  <true/>\n"
            "  <key>StandardOutPath</key>\n"
            "  <string>%s/launchd.out.log</string>\n"
            "  <key>StandardErrorPath</key>\n"
            "  <string>%s/launchd.err.log</string>\n"
            "</dict>\n"
            "</plist>\n",
            exe_real,
            cfg_real,
            with_sysproxy ? "    <string>--system-proxy</string>\n" : "",
            cfg->state_dir,
            cfg->state_dir);
    fclose(fp);

    char *l_argv[] = {"/bin/launchctl", "load", "-w", plist_path, NULL};
    pid_t pid = 0;
    if (posix_spawn(&pid, "/bin/launchctl", NULL, NULL, l_argv, environ) == 0) {
        waitpid(pid, NULL, 0);
    }
    printf("Installed and loaded launchd agent: %s\n", plist_path);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    const char *subcmd = argv[1];
    if (strcmp(subcmd, "-h") == 0 || strcmp(subcmd, "--help") == 0 || strcmp(subcmd, "help") == 0) {
        print_usage(argv[0]);
        return 0;
    }
    if (strcmp(subcmd, "-V") == 0 || strcmp(subcmd, "--version") == 0 || strcmp(subcmd, "version") == 0) {
        printf("ss2022 %s\n", SS2022_VERSION);
        return 0;
    }
    if (strcmp(subcmd, "keygen") == 0) {
        return cmd_keygen(argc >= 3 ? argv[2] : NULL);
    }

    ss_config_t cfg;
    ss_config_init_defaults(&cfg);

    static struct option long_opts[] = {
        {"config",       required_argument, NULL, 'c'},
        {"server",       required_argument, NULL, 's'},
        {"server-port",  required_argument, NULL, 'p'},
        {"method",       required_argument, NULL, 'm'},
        {"password",     required_argument, NULL, 'k'},
        {"uri",          required_argument, NULL, 'u'},
        {"mixed-port",   required_argument, NULL, 'l'},
        {"socks-port",   required_argument, NULL, 'S'},
        {"system-proxy", no_argument,       NULL, 1001},
        {"pac",          no_argument,       NULL, 1002},
        {"tun",          no_argument,       NULL, 1003},
        {"mode",         required_argument, NULL, 1004},
        {"allow-lan",    no_argument,       NULL, 1005},
        {"state-dir",    required_argument, NULL, 1006},
        {"new",          no_argument,       NULL, 1007},
        {"restart",      no_argument,       NULL, 'r'},
        {"verbose",      no_argument,       NULL, 'v'},
        {"help",         no_argument,       NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    const char *cfg_path_opt = NULL;
    const char *cli_server = NULL;
    uint16_t cli_port = 0;
    const char *cli_method = NULL;
    const char *cli_password = NULL;
    const char *cli_uri = NULL;
    int cli_mixed_port = -1;
    int cli_socks_port = -1;
    bool cli_sysproxy = false;
    bool cli_pac = false;
    bool cli_tun = false;
    bool cli_allow_lan = false;
    bool cli_new_app = false;
    bool cli_restart_app = false;
    bool verbose = false;
    const char *cli_mode = NULL;

    optind = 2;
    int ch;
    while ((ch = getopt_long(argc, argv, "c:s:p:m:k:u:l:S:rvh", long_opts, NULL)) != -1) {
        switch (ch) {
            case 'c': cfg_path_opt = optarg; break;
            case 's': cli_server = optarg; break;
            case 'p': cli_port = (uint16_t)atoi(optarg); break;
            case 'm': cli_method = optarg; break;
            case 'k': cli_password = optarg; break;
            case 'u': cli_uri = optarg; break;
            case 'l': cli_mixed_port = atoi(optarg); break;
            case 'S': cli_socks_port = atoi(optarg); break;
            case 1001: cli_sysproxy = true; break;
            case 1002: cli_sysproxy = true; cli_pac = true; break;
            case 1003: cli_tun = true; break;
            case 1004: cli_mode = optarg; break;
            case 1005: cli_allow_lan = true; break;
            case 1006: snprintf(cfg.state_dir, sizeof(cfg.state_dir), "%s", optarg); break;
            case 1007: cli_new_app = true; break;
            case 'r': cli_restart_app = true; break;
            case 'v': verbose = true; break;
            case 'h': print_usage(argv[0]); return 0;
            default: print_usage(argv[0]); return 1;
        }
    }

    /* Handle control/IPC subcommands that don't require loading remote server credentials */
    if (strcmp(subcmd, "status") == 0) {
        char resp[2048];
        if (ss_control_client_request(cfg.state_dir, "STATUS\n", resp, sizeof(resp)) == 0) {
            printf("%s", resp);
            return 0;
        }
        printf("Status: STOPPED (no active daemon in %s)\n", cfg.state_dir);
        return 1;
    }

    if (strcmp(subcmd, "stop") == 0) {
        char resp[512];
        if (ss_control_client_request(cfg.state_dir, "STOP\n", resp, sizeof(resp)) == 0) {
            printf("%s", resp);
            for (int i = 0; i < 30; i++) {
                usleep(100000);
                char ping[32];
                if (ss_control_client_request(cfg.state_dir, "PING\n", ping, sizeof(ping)) != 0) {
                    break;
                }
            }
        } else {
            printf("No running daemon found; checking for leftover macOS proxy backup to restore...\n");
            ss_sysproxy_restore(&cfg, true, true);
        }
        return 0;
    }

    if (strcmp(subcmd, "proxy") == 0) {
        if (optind >= argc) {
            fprintf(stderr, "Usage: ss2022 proxy <on|off|pac>\n");
            return 1;
        }
        const char *parg = argv[optind];
        char cmd[128], resp[512];
        snprintf(cmd, sizeof(cmd), "PROXY %s\n", parg);
        if (ss_control_client_request(cfg.state_dir, cmd, resp, sizeof(resp)) == 0) {
            printf("%s", resp);
            return (strncmp(resp, "OK", 2) == 0) ? 0 : 1;
        }
        if (strcasecmp(parg, "off") == 0) {
            ss_sysproxy_restore(&cfg, true, true);
            printf("OK macOS system proxy restored\n");
            return 0;
        }
        fprintf(stderr, "Error: ss2022 daemon is not running. Start it first with 'ss2022 start --system-proxy'.\n");
        return 1;
    }

    if (strcmp(subcmd, "tun") == 0) {
        if (optind >= argc) {
            fprintf(stderr, "Usage: ss2022 tun <on|off>\n");
            return 1;
        }
        char cmd[128], resp[512];
        snprintf(cmd, sizeof(cmd), "TUN %s\n", argv[optind]);
        if (ss_control_client_request(cfg.state_dir, cmd, resp, sizeof(resp)) == 0) {
            printf("%s", resp);
            return (strncmp(resp, "OK", 2) == 0) ? 0 : 1;
        }
        fprintf(stderr, "Error: ss2022 daemon is not running. Start TUN mode with 'sudo ss2022 start --tun'.\n");
        return 1;
    }

    if (strcmp(subcmd, "mode") == 0) {
        if (optind >= argc) {
            fprintf(stderr, "Usage: ss2022 mode <global|rule|pac|direct>\n");
            return 1;
        }
        char cmd[128], resp[512];
        snprintf(cmd, sizeof(cmd), "MODE %s\n", argv[optind]);
        if (ss_control_client_request(cfg.state_dir, cmd, resp, sizeof(resp)) == 0) {
            printf("%s", resp);
            return (strncmp(resp, "OK", 2) == 0) ? 0 : 1;
        }
        fprintf(stderr, "Error: ss2022 daemon is not running.\n");
        return 1;
    }

    if (strcmp(subcmd, "node") == 0) {
        const char *action = (optind < argc) ? argv[optind] : "list";
        const char *arg = (optind + 1 < argc) ? argv[optind + 1] : "";
        char cmd[256], resp[2048];
        snprintf(cmd, sizeof(cmd), "NODE %s %s\n", action, arg);
        if (ss_control_client_request(cfg.state_dir, cmd, resp, sizeof(resp)) == 0) {
            printf("%s", resp);
            return (strncmp(resp, "ERR", 3) == 0) ? 1 : 0;
        }
        fprintf(stderr, "Error: ss2022 daemon is not running.\n");
        return 1;
    }

    if (strcmp(subcmd, "import") == 0) {
        if (optind >= argc) {
            fprintf(stderr, "Usage: ss2022 import <ss://...> [-c config.json]\n");
            return 1;
        }
        const char *uri = argv[optind];
        const char *target_cfg = cfg_path_opt ? cfg_path_opt : "./config.json";
        char err[256] = {0};

        struct stat st;
        if (stat(target_cfg, &st) == 0) {
            ss_config_load_file(&cfg, target_cfg, NULL, 0);
        }
        ss_node_t node;
        if (ss_config_parse_uri(uri, &node, err, sizeof(err)) != 0) {
            fprintf(stderr, "Error parsing ss:// URI: %s\n", err);
            return 1;
        }
        if (ss_config_add_or_replace_node(&cfg, &node) != 0 ||
            ss_config_save_file(&cfg, target_cfg, err, sizeof(err)) != 0) {
            fprintf(stderr, "Error saving config '%s': %s\n", target_cfg, err);
            return 1;
        }
        printf("Imported node '%s' (%s:%u, %s) into %s\n",
               node.name, node.server, node.server_port, node.method, target_cfg);
        return 0;
    }

    /* Load optional config file for launch / test / service / run / start */
    char resolved_cfg[600] = {0};
    if (cfg_path_opt) {
        snprintf(resolved_cfg, sizeof(resolved_cfg), "%s", cfg_path_opt);
    } else {
        resolve_default_config_path(&cfg, resolved_cfg, sizeof(resolved_cfg));
    }

    char err[256] = {0};
    if (resolved_cfg[0] != '\0') {
        if (ss_config_load_file(&cfg, resolved_cfg, err, sizeof(err)) != 0) {
            if (cfg_path_opt || (strcmp(subcmd, "run") == 0 || strcmp(subcmd, "start") == 0)) {
                if (!cli_uri && !cli_server) {
                    fprintf(stderr, "Config error: %s\n", err);
                    return 1;
                }
            }
        }
    }

    if (cli_mixed_port >= 0) cfg.mixed_port = (uint16_t)cli_mixed_port;
    if (cli_socks_port >= 0) cfg.socks_port = (uint16_t)cli_socks_port;
    if (cli_sysproxy) cfg.system_proxy = true;
    if (cli_pac) { cfg.system_proxy = true; cfg.system_proxy_pac = true; }
    if (cli_tun) cfg.enable_tun = true;
    if (cli_allow_lan) cfg.allow_lan = true;
    if (cli_mode && ss_mode_from_name(cli_mode, &cfg.mode) != 0) {
        fprintf(stderr, "Invalid routing mode '%s'\n", cli_mode);
        return 1;
    }

    if (strcmp(subcmd, "launch") == 0) {
        if (optind >= argc) {
            fprintf(stderr, "Usage: ss2022 launch <Antigravity|Gemini|AppName> [--restart|-r] [--system-proxy] [--new]\n");
            return 1;
        }
        const char *app = argv[optind];
        if (cli_sysproxy) {
            char presp[512];
            const char *pcmd = cli_pac ? "PROXY pac\n" : "PROXY on\n";
            if (ss_control_client_request(cfg.state_dir, pcmd, presp, sizeof(presp)) == 0) {
                printf("%s", presp);
            } else {
                ss_sysproxy_enable(&cfg, cli_pac);
            }
        }
        if (ss_macos_launch_app_with_proxy(&cfg, app, cli_new_app, cli_restart_app) != 0) {
            fprintf(stderr, "Failed to launch '%s'\n", app);
            return 1;
        }
        printf("%s '%s' with proxy grpc/http/https=http://127.0.0.1:%u socks5=socks5h://127.0.0.1:%u\n",
               cli_restart_app ? "Restarted" : "Launched",
               app, cfg.mixed_port, cfg.socks_port ? cfg.socks_port : cfg.mixed_port);
        if (strcasestr(app, "gemini") != NULL && !ss_macos_is_system_proxy_enabled()) {
            char sresp[1024];
            bool tun_on = (ss_control_client_request(cfg.state_dir, "STATUS\n", sresp, sizeof(sresp)) == 0 &&
                           strstr(sresp, "TUN Interface:  utun") != NULL);
            if (!tun_on) {
                printf("Note: macOS System Proxy is currently OFF. Gemini.app uses Apple CFNetwork for auth/REST; "
                       "run './bin/ss2022 proxy on' (or pass --system-proxy / --tun) so CFNetwork also uses the proxy.\n");
            }
        }
        return 0;
    }

    if (strcmp(subcmd, "test") == 0) {
        return cmd_test(&cfg, (optind < argc) ? argv[optind] : NULL);
    }

    if (strcmp(subcmd, "service") == 0) {
        if (optind >= argc) {
            fprintf(stderr, "Usage: ss2022 service <install|uninstall> [-c config.json] [--system-proxy]\n");
            return 1;
        }
        if (resolved_cfg[0]) snprintf(cfg.config_path, sizeof(cfg.config_path), "%s", resolved_cfg);
        return cmd_service(&cfg, argv[optind], cfg.system_proxy);
    }

    if (strcmp(subcmd, "run") == 0 || strcmp(subcmd, "start") == 0) {
        if (cli_uri) {
            ss_node_t n;
            if (ss_config_parse_uri(cli_uri, &n, err, sizeof(err)) != 0) {
                fprintf(stderr, "Invalid --uri: %s\n", err);
                return 1;
            }
            ss_config_add_or_replace_node(&cfg, &n);
        } else if (cli_server) {
            ss_node_t n;
            memset(&n, 0, sizeof(n));
            snprintf(n.name, sizeof(n.name), "cli-server");
            snprintf(n.server, sizeof(n.server), "%s", cli_server);
            n.server_port = cli_port;
            snprintf(n.method, sizeof(n.method), "%s", cli_method ? cli_method : "2022-blake3-aes-256-gcm");
            snprintf(n.password, sizeof(n.password), "%s", cli_password ? cli_password : "");
            if (ss_node_validate_and_parse_keys(&n, err, sizeof(err)) != 0) {
                fprintf(stderr, "Invalid CLI server parameters: %s\n", err);
                return 1;
            }
            ss_config_add_or_replace_node(&cfg, &n);
        }

        if (cfg.node_count == 0) {
            fprintf(stderr, "Error: no Shadowsocks 2022 server configured. Provide -c config.json, --uri ss://..., or -s/-p/-m/-k.\n");
            return 1;
        }
        return run_daemon_instance(&cfg, strcmp(subcmd, "start") == 0, verbose);
    }

    fprintf(stderr, "Unknown command '%s'\n\n", subcmd);
    print_usage(argv[0]);
    return 1;
}
