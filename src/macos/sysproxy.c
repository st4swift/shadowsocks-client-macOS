#include "macos/sysproxy.h"

#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <errno.h>
#include <json-c/json.h>
#include <libproc.h>
#include <limits.h>
#include <ifaddrs.h>
#include <net/if.h>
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

static bool cfstr_to_cstr(CFStringRef s, char *out, size_t cap) {
    if (!s || !out || cap == 0) {
        return false;
    }
    out[0] = '\0';
    return CFStringGetCString(s, out, (CFIndex)cap, kCFStringEncodingUTF8);
}

static int cfnum_to_int(CFTypeRef ref, int def_val) {
    if (!ref || CFGetTypeID(ref) != CFNumberGetTypeID()) {
        return def_val;
    }
    int val = def_val;
    CFNumberGetValue((CFNumberRef)ref, kCFNumberIntType, &val);
    return val;
}

static int run_cmd_argv(char *const argv[]) {
    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], NULL, NULL, argv, environ);
    if (rc != 0) {
        return -1;
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

int ss_macos_get_primary_egress(char *out_ifname,
                                size_t ifname_cap,
                                unsigned int *out_ifindex,
                                char *out_gw4,
                                size_t gw4_cap,
                                char *out_gw6,
                                size_t gw6_cap) {
    if (out_ifname && ifname_cap > 0) out_ifname[0] = '\0';
    if (out_ifindex) *out_ifindex = 0;
    if (out_gw4 && gw4_cap > 0) out_gw4[0] = '\0';
    if (out_gw6 && gw6_cap > 0) out_gw6[0] = '\0';

    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("ss2022"), NULL, NULL);
    if (!store) {
        return -1;
    }

    char ifname[IF_NAMESIZE] = {0};
    CFDictionaryRef v4 = SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/IPv4"));
    if (v4 && CFGetTypeID(v4) == CFDictionaryGetTypeID()) {
        CFStringRef pif = CFDictionaryGetValue(v4, CFSTR("PrimaryInterface"));
        if (pif && CFGetTypeID(pif) == CFStringGetTypeID()) {
            cfstr_to_cstr(pif, ifname, sizeof(ifname));
        }
        CFStringRef rtr = CFDictionaryGetValue(v4, CFSTR("Router"));
        if (rtr && CFGetTypeID(rtr) == CFStringGetTypeID() && out_gw4 && gw4_cap > 0) {
            cfstr_to_cstr(rtr, out_gw4, gw4_cap);
        }
    }
    if (v4) CFRelease(v4);

    CFDictionaryRef v6 = SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/IPv6"));
    if (v6 && CFGetTypeID(v6) == CFDictionaryGetTypeID()) {
        if (ifname[0] == '\0') {
            CFStringRef pif6 = CFDictionaryGetValue(v6, CFSTR("PrimaryInterface"));
            if (pif6 && CFGetTypeID(pif6) == CFStringGetTypeID()) {
                cfstr_to_cstr(pif6, ifname, sizeof(ifname));
            }
        }
        CFStringRef rtr6 = CFDictionaryGetValue(v6, CFSTR("Router"));
        if (rtr6 && CFGetTypeID(rtr6) == CFStringGetTypeID() && out_gw6 && gw6_cap > 0) {
            cfstr_to_cstr(rtr6, out_gw6, gw6_cap);
        }
    }
    if (v6) CFRelease(v6);
    CFRelease(store);

    /* If PrimaryInterface currently points to a utun device, dynamically scan for an
       active UP+RUNNING non-virtual physical interface (handles USB-C/Thunderbolt en5/en7) */
    if (strncmp(ifname, "utun", 4) == 0 || ifname[0] == '\0') {
        char found_if[IF_NAMESIZE] = {0};
        struct ifaddrs *ifap = NULL;
        if (getifaddrs(&ifap) == 0) {
            for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
                if (!ifa->ifa_name || !ifa->ifa_addr) continue;
                if ((ifa->ifa_flags & (IFF_UP | IFF_RUNNING | IFF_LOOPBACK)) != (IFF_UP | IFF_RUNNING)) {
                    continue;
                }
                if (strncmp(ifa->ifa_name, "en", 2) != 0) continue;
                if (ifa->ifa_addr->sa_family == AF_INET) {
                    uint32_t ip = ntohl(((struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr);
                    if ((ip >> 16) == 0xA9FEU) continue; /* skip link-local 169.254.x.x */
                    snprintf(found_if, sizeof(found_if), "%s", ifa->ifa_name);
                    break;
                }
                if (ifa->ifa_addr->sa_family == AF_INET6 && found_if[0] == '\0') {
                    const struct in6_addr *a6 = &((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr;
                    if (!IN6_IS_ADDR_LINKLOCAL(a6)) {
                        snprintf(found_if, sizeof(found_if), "%s", ifa->ifa_name);
                    }
                }
            }
            freeifaddrs(ifap);
        }
        snprintf(ifname, sizeof(ifname), "%s", found_if[0] ? found_if : "en0");
    }

    unsigned int idx = if_nametoindex(ifname);
    if (out_ifname && ifname_cap > 0) {
        snprintf(out_ifname, ifname_cap, "%s", ifname);
    }
    if (out_ifindex) {
        *out_ifindex = idx;
    }
    return (idx > 0) ? 0 : -1;
}

static void backup_path_for_cfg(const ss_config_t *cfg, char *out, size_t cap) {
    snprintf(out, cap, "%s/macos_proxy_backup.json", cfg->state_dir);
}

static bool service_is_active_hardware(SCNetworkServiceRef svc, char *out_name, size_t name_cap) {
    if (!SCNetworkServiceGetEnabled(svc)) {
        return false;
    }
    CFStringRef name_cf = SCNetworkServiceGetName(svc);
    if (!cfstr_to_cstr(name_cf, out_name, name_cap) || out_name[0] == '\0') {
        return false;
    }
    SCNetworkInterfaceRef iface = SCNetworkServiceGetInterface(svc);
    if (!iface) {
        return false;
    }
    /* Unwrap layered interfaces (e.g., PPPoE / VLAN) to find underlying BSD device */
    char bsd_name[64] = {0};
    CFStringRef bsd_cf = SCNetworkInterfaceGetBSDName(iface);
    if (bsd_cf) {
        cfstr_to_cstr(bsd_cf, bsd_name, sizeof(bsd_name));
    }
    /* Skip VPN / utun / ipsec / bluetooth PAN virtual services */
    if (strncmp(bsd_name, "utun", 4) == 0 || strncmp(bsd_name, "ipsec", 5) == 0) {
        return false;
    }
    /* Check if this interface actually has an assigned IPv4/IPv6 address or is Wi-Fi / Ethernet */
    CFStringRef type_cf = SCNetworkInterfaceGetInterfaceType(iface);
    if (type_cf) {
        if (CFEqual(type_cf, kSCNetworkInterfaceTypeIEEE80211) ||
            CFEqual(type_cf, kSCNetworkInterfaceTypeEthernet)) {
            return true;
        }
    }
    return bsd_name[0] == 'e' && bsd_name[1] == 'n';
}

int ss_sysproxy_snapshot_if_needed(const ss_config_t *cfg) {
    if (!cfg) return -1;
    ss_config_ensure_state_dir(cfg);

    char bpath[600];
    backup_path_for_cfg(cfg, bpath, sizeof(bpath));
    struct stat st;
    if (stat(bpath, &st) == 0 && st.st_size > 2) {
        /* Backup already exists; preserve it so we never overwrite original user settings */
        return 0;
    }

    SCPreferencesRef prefs = SCPreferencesCreate(NULL, CFSTR("ss2022-snapshot"), NULL);
    if (!prefs) {
        return -1;
    }
    CFArrayRef services = SCNetworkServiceCopyAll(prefs);
    if (!services) {
        CFRelease(prefs);
        return -1;
    }

    struct json_object *root = json_object_new_object();
    struct json_object *svc_arr = json_object_new_array();

    CFIndex count = CFArrayGetCount(services);
    for (CFIndex i = 0; i < count; i++) {
        SCNetworkServiceRef svc = (SCNetworkServiceRef)CFArrayGetValueAtIndex(services, i);
        char svc_name[128] = {0};
        if (!service_is_active_hardware(svc, svc_name, sizeof(svc_name))) {
            continue;
        }

        struct json_object *jitem = json_object_new_object();
        json_object_object_add(jitem, "service", json_object_new_string(svc_name));

        /* Read current Proxies dictionary */
        SCNetworkProtocolRef proto_proxy = SCNetworkServiceCopyProtocol(svc, kSCNetworkProtocolTypeProxies);
        CFDictionaryRef pdict = proto_proxy ? SCNetworkProtocolGetConfiguration(proto_proxy) : NULL;

        int http_en = 0, http_port = 0, https_en = 0, https_port = 0, socks_en = 0, socks_port = 0, pac_en = 0;
        char http_host[256] = {0}, https_host[256] = {0}, socks_host[256] = {0}, pac_url[512] = {0};
        struct json_object *exc_arr = json_object_new_array();

        if (pdict) {
            http_en    = cfnum_to_int(CFDictionaryGetValue(pdict, kSCPropNetProxiesHTTPEnable), 0);
            http_port  = cfnum_to_int(CFDictionaryGetValue(pdict, kSCPropNetProxiesHTTPPort), 0);
            cfstr_to_cstr(CFDictionaryGetValue(pdict, kSCPropNetProxiesHTTPProxy), http_host, sizeof(http_host));

            https_en   = cfnum_to_int(CFDictionaryGetValue(pdict, kSCPropNetProxiesHTTPSEnable), 0);
            https_port = cfnum_to_int(CFDictionaryGetValue(pdict, kSCPropNetProxiesHTTPSPort), 0);
            cfstr_to_cstr(CFDictionaryGetValue(pdict, kSCPropNetProxiesHTTPSProxy), https_host, sizeof(https_host));

            socks_en   = cfnum_to_int(CFDictionaryGetValue(pdict, kSCPropNetProxiesSOCKSEnable), 0);
            socks_port = cfnum_to_int(CFDictionaryGetValue(pdict, kSCPropNetProxiesSOCKSPort), 0);
            cfstr_to_cstr(CFDictionaryGetValue(pdict, kSCPropNetProxiesSOCKSProxy), socks_host, sizeof(socks_host));

            pac_en     = cfnum_to_int(CFDictionaryGetValue(pdict, kSCPropNetProxiesProxyAutoConfigEnable), 0);
            cfstr_to_cstr(CFDictionaryGetValue(pdict, kSCPropNetProxiesProxyAutoConfigURLString), pac_url, sizeof(pac_url));

            CFArrayRef exc = CFDictionaryGetValue(pdict, kSCPropNetProxiesExceptionsList);
            if (exc && CFGetTypeID(exc) == CFArrayGetTypeID()) {
                CFIndex en = CFArrayGetCount(exc);
                for (CFIndex k = 0; k < en; k++) {
                    char ebuf[256] = {0};
                    if (cfstr_to_cstr(CFArrayGetValueAtIndex(exc, k), ebuf, sizeof(ebuf)) && ebuf[0]) {
                        json_object_array_add(exc_arr, json_object_new_string(ebuf));
                    }
                }
            }
        }
        if (proto_proxy) CFRelease(proto_proxy);

        json_object_object_add(jitem, "http_enable", json_object_new_int(http_en));
        json_object_object_add(jitem, "http_host", json_object_new_string(http_host));
        json_object_object_add(jitem, "http_port", json_object_new_int(http_port));
        json_object_object_add(jitem, "https_enable", json_object_new_int(https_en));
        json_object_object_add(jitem, "https_host", json_object_new_string(https_host));
        json_object_object_add(jitem, "https_port", json_object_new_int(https_port));
        json_object_object_add(jitem, "socks_enable", json_object_new_int(socks_en));
        json_object_object_add(jitem, "socks_host", json_object_new_string(socks_host));
        json_object_object_add(jitem, "socks_port", json_object_new_int(socks_port));
        json_object_object_add(jitem, "pac_enable", json_object_new_int(pac_en));
        json_object_object_add(jitem, "pac_url", json_object_new_string(pac_url));
        json_object_object_add(jitem, "exceptions", exc_arr);

        /* Read current manual DNS servers (empty array means DHCP automatic DNS!) */
        SCNetworkProtocolRef proto_dns = SCNetworkServiceCopyProtocol(svc, kSCNetworkProtocolTypeDNS);
        CFDictionaryRef ddict = proto_dns ? SCNetworkProtocolGetConfiguration(proto_dns) : NULL;
        struct json_object *dns_arr = json_object_new_array();
        if (ddict) {
            CFArrayRef addrs = CFDictionaryGetValue(ddict, kSCPropNetDNSServerAddresses);
            if (addrs && CFGetTypeID(addrs) == CFArrayGetTypeID()) {
                CFIndex dn = CFArrayGetCount(addrs);
                for (CFIndex k = 0; k < dn; k++) {
                    char dbuf[128] = {0};
                    if (cfstr_to_cstr(CFArrayGetValueAtIndex(addrs, k), dbuf, sizeof(dbuf)) && dbuf[0]) {
                        json_object_array_add(dns_arr, json_object_new_string(dbuf));
                    }
                }
            }
        }
        if (proto_dns) CFRelease(proto_dns);
        json_object_object_add(jitem, "dns_servers", dns_arr);

        json_object_array_add(svc_arr, jitem);
    }

    json_object_object_add(root, "services", svc_arr);
    int rc = json_object_to_file_ext(bpath, root, JSON_C_TO_STRING_PRETTY);
    json_object_put(root);
    CFRelease(services);
    CFRelease(prefs);
    return rc;
}

static uid_t detect_gui_uid(void) {
    const char *sudo_uid = getenv("SUDO_UID");
    if (sudo_uid && sudo_uid[0] != '\0') {
        long u = strtol(sudo_uid, NULL, 10);
        if (u > 0) return (uid_t)u;
    }
    uid_t console_uid = 0;
    CFStringRef user = SCDynamicStoreCopyConsoleUser(NULL, &console_uid, NULL);
    if (user) {
        CFRelease(user);
        if (console_uid > 0) return console_uid;
    }
    return getuid();
}

static void launchctl_set_var(const char *key, const char *val) {
    if (getuid() == 0) {
        uid_t gui_uid = detect_gui_uid();
        if (gui_uid > 0) {
            char uid_str[32];
            snprintf(uid_str, sizeof(uid_str), "%u", (unsigned)gui_uid);
            char *argv[] = {"/bin/launchctl", "asuser", uid_str, "/bin/launchctl",
                            (char *)(val ? "setenv" : "unsetenv"), (char *)key, (char *)val, NULL};
            run_cmd_argv(argv);
            return;
        }
    }
    char *argv[] = {"/bin/launchctl", (char *)(val ? "setenv" : "unsetenv"), (char *)key, (char *)val, NULL};
    run_cmd_argv(argv);
}

static void apply_launchctl_proxy_env(uint16_t mixed_port, uint16_t socks_port, bool enable) {
    static const char *keys_http[] = {
        "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "grpc_proxy", "GRPC_PROXY"
    };
    static const char *keys_all[] = {"all_proxy", "ALL_PROXY"};
    static const char *keys_no[]  = {"no_proxy", "NO_PROXY"};

    if (!enable) {
        for (size_t i = 0; i < 6; i++) launchctl_set_var(keys_http[i], NULL);
        for (size_t i = 0; i < 2; i++) launchctl_set_var(keys_all[i], NULL);
        for (size_t i = 0; i < 2; i++) launchctl_set_var(keys_no[i], NULL);
        launchctl_set_var("no_grpc_proxy", NULL);
        return;
    }

    char http_url[64];
    char socks_url[64];
    uint16_t sp = (socks_port > 0) ? socks_port : mixed_port;
    snprintf(http_url, sizeof(http_url), "http://127.0.0.1:%u", mixed_port);
    snprintf(socks_url, sizeof(socks_url), "socks5h://127.0.0.1:%u", sp);
    const char *no_val = "localhost,127.0.0.1,::1,.local,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";
    const char *no_grpc_val = "localhost,127.0.0.1,.local";

    for (size_t i = 0; i < 6; i++) launchctl_set_var(keys_http[i], http_url);
    for (size_t i = 0; i < 2; i++) launchctl_set_var(keys_all[i], socks_url);
    for (size_t i = 0; i < 2; i++) launchctl_set_var(keys_no[i], no_val);
    launchctl_set_var("no_grpc_proxy", no_grpc_val);
}

int ss_sysproxy_enable(const ss_config_t *cfg, bool pac_mode) {
    if (!cfg || cfg->mixed_port == 0) {
        return -1;
    }
    if (ss_sysproxy_snapshot_if_needed(cfg) != 0) {
        LOG_WARN("Could not create macOS network backup snapshot before enabling proxy");
    }

    char bpath[600];
    backup_path_for_cfg(cfg, bpath, sizeof(bpath));
    struct json_object *root = json_object_from_file(bpath);
    struct json_object *svc_arr = NULL;
    if (!root || !json_object_object_get_ex(root, "services", &svc_arr)) {
        if (root) json_object_put(root);
        return -1;
    }

    char mixed_str[16], socks_str[16], pac_url[128];
    uint16_t sp = (cfg->socks_port > 0) ? cfg->socks_port : cfg->mixed_port;
    snprintf(mixed_str, sizeof(mixed_str), "%u", cfg->mixed_port);
    snprintf(socks_str, sizeof(socks_str), "%u", sp);
    snprintf(pac_url, sizeof(pac_url), "http://127.0.0.1:%u/proxy.pac", cfg->mixed_port);

    int failures = 0;
    size_t n = json_object_array_length(svc_arr);
    for (size_t i = 0; i < n; i++) {
        struct json_object *item = json_object_array_get_idx(svc_arr, i);
        struct json_object *jsvc = NULL;
        if (!item || !json_object_object_get_ex(item, "service", &jsvc)) continue;
        const char *svc = json_object_get_string(jsvc);
        if (!svc || !svc[0]) continue;

        if (pac_mode) {
            char *a1[] = {"/usr/sbin/networksetup", "-setautoproxyurl", (char *)svc, pac_url, NULL};
            char *a2[] = {"/usr/sbin/networksetup", "-setautoproxystate", (char *)svc, "on", NULL};
            char *a3[] = {"/usr/sbin/networksetup", "-setwebproxystate", (char *)svc, "off", NULL};
            char *a4[] = {"/usr/sbin/networksetup", "-setsecurewebproxystate", (char *)svc, "off", NULL};
            char *a5[] = {"/usr/sbin/networksetup", "-setsocksfirewallproxystate", (char *)svc, "off", NULL};
            if (run_cmd_argv(a1) != 0 || run_cmd_argv(a2) != 0) failures++;
            run_cmd_argv(a3);
            run_cmd_argv(a4);
            run_cmd_argv(a5);
        } else {
            char *a1[] = {"/usr/sbin/networksetup", "-setwebproxy", (char *)svc, "127.0.0.1", mixed_str, NULL};
            char *a2[] = {"/usr/sbin/networksetup", "-setwebproxystate", (char *)svc, "on", NULL};
            char *a3[] = {"/usr/sbin/networksetup", "-setsecurewebproxy", (char *)svc, "127.0.0.1", mixed_str, NULL};
            char *a4[] = {"/usr/sbin/networksetup", "-setsecurewebproxystate", (char *)svc, "on", NULL};
            char *a5[] = {"/usr/sbin/networksetup", "-setsocksfirewallproxy", (char *)svc, "127.0.0.1", socks_str, NULL};
            char *a6[] = {"/usr/sbin/networksetup", "-setsocksfirewallproxystate", (char *)svc, "on", NULL};
            char *a7[] = {"/usr/sbin/networksetup", "-setautoproxystate", (char *)svc, "off", NULL};
            char *a8[] = {"/usr/sbin/networksetup", "-setproxybypassdomains", (char *)svc,
                          "127.0.0.1", "::1", "localhost", "*.local",
                          "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254/16", NULL};
            if (run_cmd_argv(a1) != 0 || run_cmd_argv(a2) != 0 ||
                run_cmd_argv(a3) != 0 || run_cmd_argv(a4) != 0 ||
                run_cmd_argv(a5) != 0 || run_cmd_argv(a6) != 0) {
                failures++;
            }
            run_cmd_argv(a7);
            run_cmd_argv(a8);
        }
        LOG_INFO("Enabled macOS %s proxy on network service '%s' (HTTP/HTTPS=127.0.0.1:%s, SOCKS5=127.0.0.1:%s)",
                 pac_mode ? "PAC" : "System", svc, mixed_str, socks_str);
    }

    apply_launchctl_proxy_env(cfg->mixed_port, sp, true);
    json_object_put(root);
    return (failures == 0) ? 0 : -1;
}

int ss_sysproxy_set_tun_dns(const ss_config_t *cfg, const char *dns_ip) {
    if (!cfg || !dns_ip) return -1;
    ss_sysproxy_snapshot_if_needed(cfg);

    char bpath[600];
    backup_path_for_cfg(cfg, bpath, sizeof(bpath));
    struct json_object *root = json_object_from_file(bpath);
    struct json_object *svc_arr = NULL;
    if (!root || !json_object_object_get_ex(root, "services", &svc_arr)) {
        if (root) json_object_put(root);
        return -1;
    }

    size_t n = json_object_array_length(svc_arr);
    for (size_t i = 0; i < n; i++) {
        struct json_object *item = json_object_array_get_idx(svc_arr, i);
        struct json_object *jsvc = NULL;
        if (!item || !json_object_object_get_ex(item, "service", &jsvc)) continue;
        const char *svc = json_object_get_string(jsvc);
        if (!svc || !svc[0]) continue;
        char *argv[] = {"/usr/sbin/networksetup", "-setdnsservers", (char *)svc, (char *)dns_ip, NULL};
        run_cmd_argv(argv);
    }
    /* Flush macOS mDNSResponder cache so Gemini / Antigravity immediately resolve via Fake-IP DNS */
    char *flush1[] = {"/usr/bin/dscacheutil", "-flushcache", NULL};
    char *flush2[] = {"/usr/bin/killall", "-HUP", "mDNSResponder", NULL};
    run_cmd_argv(flush1);
    run_cmd_argv(flush2);

    json_object_put(root);
    return 0;
}

static const char *jstr_or(struct json_object *obj, const char *k, const char *def) {
    struct json_object *v = NULL;
    if (json_object_object_get_ex(obj, k, &v) && v && json_object_is_type(v, json_type_string)) {
        return json_object_get_string(v);
    }
    return def;
}

static int jint_or(struct json_object *obj, const char *k, int def) {
    struct json_object *v = NULL;
    if (json_object_object_get_ex(obj, k, &v) && v) {
        return json_object_get_int(v);
    }
    return def;
}

int ss_sysproxy_restore(const ss_config_t *cfg, bool restore_proxy, bool restore_dns) {
    if (!cfg) return -1;
    if (restore_proxy) {
        apply_launchctl_proxy_env(0, 0, false);
    }

    char bpath[600];
    backup_path_for_cfg(cfg, bpath, sizeof(bpath));
    struct stat st;
    if (stat(bpath, &st) != 0) {
        return 0;
    }

    struct json_object *root = json_object_from_file(bpath);
    struct json_object *svc_arr = NULL;
    if (!root || !json_object_object_get_ex(root, "services", &svc_arr)) {
        if (root) json_object_put(root);
        return -1;
    }

    size_t n = json_object_array_length(svc_arr);
    for (size_t i = 0; i < n; i++) {
        struct json_object *item = json_object_array_get_idx(svc_arr, i);
        if (!item) continue;
        const char *svc = jstr_or(item, "service", "");
        if (!svc[0]) continue;

        if (restore_proxy) {
            int http_en = jint_or(item, "http_enable", 0);
            const char *http_h = jstr_or(item, "http_host", "");
            int http_p = jint_or(item, "http_port", 0);
            if (http_en && http_h[0] && http_p > 0) {
                char ps[16]; snprintf(ps, sizeof(ps), "%d", http_p);
                char *a[] = {"/usr/sbin/networksetup", "-setwebproxy", (char *)svc, (char *)http_h, ps, NULL};
                run_cmd_argv(a);
            }
            char *hs[] = {"/usr/sbin/networksetup", "-setwebproxystate", (char *)svc, http_en ? "on" : "off", NULL};
            run_cmd_argv(hs);

            int https_en = jint_or(item, "https_enable", 0);
            const char *https_h = jstr_or(item, "https_host", "");
            int https_p = jint_or(item, "https_port", 0);
            if (https_en && https_h[0] && https_p > 0) {
                char ps[16]; snprintf(ps, sizeof(ps), "%d", https_p);
                char *a[] = {"/usr/sbin/networksetup", "-setsecurewebproxy", (char *)svc, (char *)https_h, ps, NULL};
                run_cmd_argv(a);
            }
            char *hss[] = {"/usr/sbin/networksetup", "-setsecurewebproxystate", (char *)svc, https_en ? "on" : "off", NULL};
            run_cmd_argv(hss);

            int socks_en = jint_or(item, "socks_enable", 0);
            const char *socks_h = jstr_or(item, "socks_host", "");
            int socks_p = jint_or(item, "socks_port", 0);
            if (socks_en && socks_h[0] && socks_p > 0) {
                char ps[16]; snprintf(ps, sizeof(ps), "%d", socks_p);
                char *a[] = {"/usr/sbin/networksetup", "-setsocksfirewallproxy", (char *)svc, (char *)socks_h, ps, NULL};
                run_cmd_argv(a);
            }
            char *ss[] = {"/usr/sbin/networksetup", "-setsocksfirewallproxystate", (char *)svc, socks_en ? "on" : "off", NULL};
            run_cmd_argv(ss);

            int pac_en = jint_or(item, "pac_enable", 0);
            const char *pac_u = jstr_or(item, "pac_url", "");
            if (pac_en && pac_u[0]) {
                char *a[] = {"/usr/sbin/networksetup", "-setautoproxyurl", (char *)svc, (char *)pac_u, NULL};
                run_cmd_argv(a);
            }
            char *ps[] = {"/usr/sbin/networksetup", "-setautoproxystate", (char *)svc, pac_en ? "on" : "off", NULL};
            run_cmd_argv(ps);

            struct json_object *exc = NULL;
            if (json_object_object_get_ex(item, "exceptions", &exc) && exc && json_object_is_type(exc, json_type_array)) {
                size_t en = json_object_array_length(exc);
                char *argv_exc[40];
                size_t k = 0;
                argv_exc[k++] = "/usr/sbin/networksetup";
                argv_exc[k++] = "-setproxybypassdomains";
                argv_exc[k++] = (char *)svc;
                if (en == 0) {
                    argv_exc[k++] = "Empty";
                } else {
                    for (size_t e = 0; e < en && k < 38; e++) {
                        argv_exc[k++] = (char *)json_object_get_string(json_object_array_get_idx(exc, e));
                    }
                }
                argv_exc[k] = NULL;
                run_cmd_argv(argv_exc);
            }
        }

        if (restore_dns) {
            struct json_object *dns = NULL;
            if (json_object_object_get_ex(item, "dns_servers", &dns) && dns && json_object_is_type(dns, json_type_array)) {
                size_t dn = json_object_array_length(dns);
                char *argv_dns[24];
                size_t k = 0;
                argv_dns[k++] = "/usr/sbin/networksetup";
                argv_dns[k++] = "-setdnsservers";
                argv_dns[k++] = (char *)svc;
                if (dn == 0) {
                    argv_dns[k++] = "Empty";
                } else {
                    for (size_t d = 0; d < dn && k < 22; d++) {
                        argv_dns[k++] = (char *)json_object_get_string(json_object_array_get_idx(dns, d));
                    }
                }
                argv_dns[k] = NULL;
                run_cmd_argv(argv_dns);
            }
        }
        LOG_INFO("Restored macOS network settings for service '%s'", svc);
    }

    if (restore_dns) {
        char *flush1[] = {"/usr/bin/dscacheutil", "-flushcache", NULL};
        char *flush2[] = {"/usr/bin/killall", "-HUP", "mDNSResponder", NULL};
        run_cmd_argv(flush1);
        run_cmd_argv(flush2);
    }

    json_object_put(root);
    if (restore_proxy && restore_dns) {
        unlink(bpath);
    }
    return 0;
}

bool ss_macos_is_system_proxy_enabled(void) {
    CFDictionaryRef proxies = SCDynamicStoreCopyProxies(NULL);
    if (!proxies) {
        return false;
    }
    bool enabled = (cfnum_to_int(CFDictionaryGetValue(proxies, kSCPropNetProxiesHTTPEnable), 0) != 0) ||
                   (cfnum_to_int(CFDictionaryGetValue(proxies, kSCPropNetProxiesHTTPSEnable), 0) != 0) ||
                   (cfnum_to_int(CFDictionaryGetValue(proxies, kSCPropNetProxiesSOCKSEnable), 0) != 0) ||
                   (cfnum_to_int(CFDictionaryGetValue(proxies, kSCPropNetProxiesProxyAutoConfigEnable), 0) != 0);
    CFRelease(proxies);
    return enabled;
}

static bool try_resolve_bundle_dir(const char *candidate, char *out_real, size_t out_cap) {
    char resolved[PATH_MAX];
    if (!realpath(candidate, resolved)) {
        return false;
    }
    size_t rlen = strlen(resolved);
    if (rlen < 5 || strcasecmp(resolved + rlen - 4, ".app") != 0) {
        return false;
    }
    struct stat st;
    if (stat(resolved, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return false;
    }
    snprintf(out_real, out_cap, "%s", resolved);
    return true;
}

static bool resolve_macos_app_bundle(const char *app_name_or_path, char *out_bundle, size_t out_cap) {
    if (!app_name_or_path || !app_name_or_path[0] || !out_bundle || out_cap == 0) {
        return false;
    }
    out_bundle[0] = '\0';

    if (try_resolve_bundle_dir(app_name_or_path, out_bundle, out_cap)) {
        return true;
    }

    char base[256];
    snprintf(base, sizeof(base), "%s", app_name_or_path);
    size_t blen = strlen(base);
    if (blen > 4 && strcasecmp(base + blen - 4, ".app") == 0) {
        base[blen - 4] = '\0';
    }

    char cand[PATH_MAX];
    snprintf(cand, sizeof(cand), "/Applications/%s.app", base);
    if (try_resolve_bundle_dir(cand, out_bundle, out_cap)) return true;

    snprintf(cand, sizeof(cand), "/System/Applications/%s.app", base);
    if (try_resolve_bundle_dir(cand, out_bundle, out_cap)) return true;

    const char *home = getenv("HOME");
    if (home && home[0]) {
        snprintf(cand, sizeof(cand), "%s/Applications/%s.app", home, base);
        if (try_resolve_bundle_dir(cand, out_bundle, out_cap)) return true;

        snprintf(cand, sizeof(cand), "%s/Applications/Chrome Apps.localized/%s.app", home, base);
        if (try_resolve_bundle_dir(cand, out_bundle, out_cap)) return true;
    }
    return false;
}

/* Counts processes whose executable resides inside <bundle_path>/Contents/ (e.g. main binary + Helpers/ + XPC),
   optionally sending sig_to_send (>0) to each matched PID. Never touches unrelated apps! */
static int count_or_signal_bundle_pids(const char *bundle_path, int sig_to_send) {
    if (!bundle_path || !bundle_path[0]) {
        return 0;
    }
    char prefix[PATH_MAX];
    int plen = snprintf(prefix, sizeof(prefix), "%s/Contents/", bundle_path);
    if (plen <= 0 || (size_t)plen >= sizeof(prefix)) {
        return 0;
    }

    int est_bytes = proc_listallpids(NULL, 0);
    if (est_bytes <= 0) {
        return 0;
    }
    size_t buf_bytes = (size_t)est_bytes * 2 + 256 * sizeof(pid_t);
    pid_t *pids = (pid_t *)malloc(buf_bytes);
    if (!pids) {
        return 0;
    }

    int actual_bytes = proc_listallpids(pids, (int)buf_bytes);
    if (actual_bytes <= 0) {
        free(pids);
        return 0;
    }
    size_t count = (size_t)actual_bytes / sizeof(pid_t);
    pid_t self_pid = getpid();
    int matched = 0;

    for (size_t i = 0; i < count; i++) {
        pid_t pid = pids[i];
        if (pid <= 1 || pid == self_pid) {
            continue;
        }
        char ppath[PROC_PIDPATHINFO_MAXSIZE];
        if (proc_pidpath(pid, ppath, sizeof(ppath)) <= 0) {
            continue;
        }
        if (strncasecmp(ppath, prefix, (size_t)plen) == 0) {
            matched++;
            if (sig_to_send > 0) {
                kill(pid, sig_to_send);
            }
        }
    }
    free(pids);
    return matched;
}

int ss_macos_launch_app_with_proxy(const ss_config_t *cfg,
                                   const char *app_name_or_path,
                                   bool new_instance,
                                   bool restart_running) {
    if (!cfg || !app_name_or_path || !app_name_or_path[0]) {
        return -1;
    }

    char bundle_path[PATH_MAX] = {0};
    bool has_bundle = resolve_macos_app_bundle(app_name_or_path, bundle_path, sizeof(bundle_path));
    const char *open_target = has_bundle ? bundle_path : app_name_or_path;

    if (has_bundle) {
        int running = count_or_signal_bundle_pids(bundle_path, 0);
        if (running > 0) {
            if (restart_running) {
                printf("Stopping %d running process(es) inside '%s' before relaunching...\n", running, bundle_path);
                count_or_signal_bundle_pids(bundle_path, SIGTERM);
                for (int i = 0; i < 30; i++) {
                    usleep(100000);
                    if (count_or_signal_bundle_pids(bundle_path, 0) == 0) {
                        break;
                    }
                }
                if (count_or_signal_bundle_pids(bundle_path, 0) > 0) {
                    count_or_signal_bundle_pids(bundle_path, SIGKILL);
                    usleep(250000);
                }
            } else if (!new_instance) {
                fprintf(stderr,
                        "Warning: '%s' already has %d running process(es); macOS LaunchServices ignores --env "
                        "for existing processes.\n"
                        "  -> Re-run with '--restart' (-r) to restart it cleanly with proxy environment variables.\n",
                        bundle_path, running);
            }
        }
    }

    uint16_t mp = cfg->mixed_port;
    uint16_t sp = (cfg->socks_port > 0) ? cfg->socks_port : mp;

    char e_grpc[96], e_GRPC[96], e_nogrpc[96];
    char e_http[96], e_https[96], e_HTTP[96], e_HTTPS[96], e_all[96], e_ALL[96], e_no[160], e_NO[160];
    snprintf(e_grpc,   sizeof(e_grpc),   "grpc_proxy=http://127.0.0.1:%u", mp);
    snprintf(e_GRPC,   sizeof(e_GRPC),   "GRPC_PROXY=http://127.0.0.1:%u", mp);
    snprintf(e_nogrpc, sizeof(e_nogrpc), "no_grpc_proxy=localhost,127.0.0.1,.local");
    snprintf(e_http,   sizeof(e_http),   "http_proxy=http://127.0.0.1:%u", mp);
    snprintf(e_https,  sizeof(e_https),  "https_proxy=http://127.0.0.1:%u", mp);
    snprintf(e_HTTP,   sizeof(e_HTTP),   "HTTP_PROXY=http://127.0.0.1:%u", mp);
    snprintf(e_HTTPS,  sizeof(e_HTTPS),  "HTTPS_PROXY=http://127.0.0.1:%u", mp);
    snprintf(e_all,    sizeof(e_all),    "all_proxy=socks5h://127.0.0.1:%u", sp);
    snprintf(e_ALL,    sizeof(e_ALL),    "ALL_PROXY=socks5h://127.0.0.1:%u", sp);
    snprintf(e_no,     sizeof(e_no),     "no_proxy=localhost,127.0.0.1,::1,.local,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16");
    snprintf(e_NO,     sizeof(e_NO),     "NO_PROXY=localhost,127.0.0.1,::1,.local,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16");

    bool is_electron_like = (strcasestr(open_target, "antigravity") != NULL ||
                             strcasestr(open_target, "chrome") != NULL ||
                             strcasestr(open_target, "code") != NULL);

    char chrome_proxy_arg[128];
    snprintf(chrome_proxy_arg, sizeof(chrome_proxy_arg), "--proxy-server=http=127.0.0.1:%u;https=127.0.0.1:%u", mp, mp);

    char *argv[40];
    size_t k = 0;
    argv[k++] = "/usr/bin/open";
    if (new_instance) {
        argv[k++] = "-n";
    }
    argv[k++] = "--env"; argv[k++] = e_grpc;
    argv[k++] = "--env"; argv[k++] = e_GRPC;
    argv[k++] = "--env"; argv[k++] = e_nogrpc;
    argv[k++] = "--env"; argv[k++] = e_http;
    argv[k++] = "--env"; argv[k++] = e_https;
    argv[k++] = "--env"; argv[k++] = e_HTTP;
    argv[k++] = "--env"; argv[k++] = e_HTTPS;
    argv[k++] = "--env"; argv[k++] = e_all;
    argv[k++] = "--env"; argv[k++] = e_ALL;
    argv[k++] = "--env"; argv[k++] = e_no;
    argv[k++] = "--env"; argv[k++] = e_NO;
    argv[k++] = "-a";
    argv[k++] = (char *)open_target;
    if (is_electron_like) {
        argv[k++] = "--args";
        argv[k++] = chrome_proxy_arg;
        argv[k++] = "--proxy-bypass-list=<-loopback>;*.local";
    }
    argv[k] = NULL;

    return run_cmd_argv(argv);
}
