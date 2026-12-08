#ifndef SS2022_MACOS_SYSPROXY_H
#define SS2022_MACOS_SYSPROXY_H

#include "config/config.h"

/* Queries active physical egress interface (e.g. "en0") and default IPv4/IPv6 gateways via SCDynamicStore */
int ss_macos_get_primary_egress(char *out_ifname,
                                size_t ifname_cap,
                                unsigned int *out_ifindex,
                                char *out_gw4,
                                size_t gw4_cap,
                                char *out_gw6,
                                size_t gw6_cap);

/* Snapshots current macOS network services proxy & DNS settings to <state_dir>/macos_proxy_backup.json
   (no-op if a backup snapshot already exists so crash recovery never overwrites clean original state). */
int ss_sysproxy_snapshot_if_needed(const ss_config_t *cfg);

/* Enables macOS system proxy (HTTP + HTTPS + SOCKS5, or PAC URL when pac_mode==true) across active
   network services AND sets launchctl GUI environment variables for Antigravity / Gemini apps. */
int ss_sysproxy_enable(const ss_config_t *cfg, bool pac_mode);

/* Sets active network services' DNS to dns_ip (e.g. "198.18.0.1" for TUN Fake-IP mode), preserving backup. */
int ss_sysproxy_set_tun_dns(const ss_config_t *cfg, const char *dns_ip);

/* Restores all network services' original proxy & DNS settings from backup and unsets launchctl proxy vars. */
int ss_sysproxy_restore(const ss_config_t *cfg, bool restore_proxy, bool restore_dns);

/* Returns true if macOS currently has any global HTTP, HTTPS, SOCKS, or PAC system proxy enabled. */
bool ss_macos_is_system_proxy_enabled(void);

/* Launches a macOS GUI app (e.g. "Antigravity", "Gemini", or path to .app) via LaunchServices with
   explicit --env grpc_proxy/HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY so child daemons inherit the local proxy.
   When restart_running is true, cleanly terminates existing processes inside the target .app bundle first. */
int ss_macos_launch_app_with_proxy(const ss_config_t *cfg,
                                   const char *app_name_or_path,
                                   bool new_instance,
                                   bool restart_running);

#endif /* SS2022_MACOS_SYSPROXY_H */
