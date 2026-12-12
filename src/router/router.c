#include "router/router.h"

#include <ctype.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

const char *ss_route_action_name(ss_route_action_t act) {
    switch (act) {
        case SS_ACTION_PROXY:  return "PROXY";
        case SS_ACTION_DIRECT: return "DIRECT";
        case SS_ACTION_REJECT: return "REJECT";
        default:               return "PROXY";
    }
}

static bool ipv4_in_cidr(struct in_addr ip, uint32_t net_host, uint8_t prefix) {
    uint32_t mask = (prefix == 0) ? 0 : (~0U << (32 - prefix));
    uint32_t val = ntohl(ip.s_addr);
    return (val & mask) == (net_host & mask);
}

static bool ipv6_in_cidr(const struct in6_addr *ip, const struct in6_addr *net, uint8_t prefix) {
    uint8_t full_bytes = prefix / 8;
    uint8_t rem_bits = prefix % 8;
    if (full_bytes > 0 && memcmp(ip->s6_addr, net->s6_addr, full_bytes) != 0) {
        return false;
    }
    if (rem_bits > 0 && full_bytes < 16) {
        uint8_t mask = (uint8_t)(0xFF << (8 - rem_bits));
        if ((ip->s6_addr[full_bytes] & mask) != (net->s6_addr[full_bytes] & mask)) {
            return false;
        }
    }
    return true;
}

static bool domain_ends_with_ci(const char *domain, const char *suffix) {
    size_t dlen = strlen(domain);
    size_t slen = strlen(suffix);
    if (slen == 0 || dlen < slen) {
        return false;
    }
    if (strcasecmp(domain + (dlen - slen), suffix) != 0) {
        return false;
    }
    if (dlen == slen) {
        return true;
    }
    if (suffix[0] == '.') {
        return true;
    }
    return domain[dlen - slen - 1] == '.';
}

bool ss_router_is_private_or_loopback(const ss_addr_t *target) {
    if (!target) {
        return false;
    }
    if (target->atyp == SS_ATYP_IPV4) {
        /* NOTE: 198.18.0.0/15 is RFC 2544 benchmark space used for our Fake-IP DNS pool,
           so it MUST NOT be treated as direct LAN bypass! */
        if (ipv4_in_cidr(target->u.ipv4, 0xC6120000U, 15)) {
            return false;
        }
        return ipv4_in_cidr(target->u.ipv4, 0x7F000000U, 8)  || /* 127.0.0.0/8 */
               ipv4_in_cidr(target->u.ipv4, 0x0A000000U, 8)  || /* 10.0.0.0/8 */
               ipv4_in_cidr(target->u.ipv4, 0xAC100000U, 12) || /* 172.16.0.0/12 */
               ipv4_in_cidr(target->u.ipv4, 0xC0A80000U, 16) || /* 192.168.0.0/16 */
               ipv4_in_cidr(target->u.ipv4, 0xA9FE0000U, 16) || /* 169.254.0.0/16 */
               ipv4_in_cidr(target->u.ipv4, 0x00000000U, 8);    /* 0.0.0.0/8 */
    }
    if (target->atyp == SS_ATYP_IPV6) {
        if (IN6_IS_ADDR_LOOPBACK(&target->u.ipv6) ||
            IN6_IS_ADDR_LINKLOCAL(&target->u.ipv6) ||
            IN6_IS_ADDR_UNSPECIFIED(&target->u.ipv6)) {
            return true;
        }
        /* Unique local fc00::/7 */
        if ((target->u.ipv6.s6_addr[0] & 0xFE) == 0xFC) {
            return true;
        }
        return false;
    }
    if (target->atyp == SS_ATYP_DOMAIN) {
        const char *d = target->u.domain;
        if (strcasecmp(d, "localhost") == 0 ||
            domain_ends_with_ci(d, "localhost") ||
            domain_ends_with_ci(d, "local") ||
            domain_ends_with_ci(d, "lan") ||
            domain_ends_with_ci(d, "internal")) {
            return true;
        }
    }
    return false;
}

static int parse_action(const char *s, ss_route_action_t *out) {
    if (strcasecmp(s, "PROXY") == 0) {
        *out = SS_ACTION_PROXY;
        return 0;
    }
    if (strcasecmp(s, "DIRECT") == 0) {
        *out = SS_ACTION_DIRECT;
        return 0;
    }
    if (strcasecmp(s, "REJECT") == 0) {
        *out = SS_ACTION_REJECT;
        return 0;
    }
    return -1;
}

static char *trim_ws(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[--n] = '\0';
    }
    return s;
}

static int compile_one_rule(const char *line, ss_compiled_rule_t *out) {
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", line);
    char *save = NULL;
    char *t1 = strtok_r(buf, ",", &save);
    char *t2 = strtok_r(NULL, ",", &save);
    char *t3 = strtok_r(NULL, ",", &save);
    if (!t1 || !t2) {
        return -1;
    }
    t1 = trim_ws(t1);
    t2 = trim_ws(t2);

    memset(out, 0, sizeof(*out));
    if (strcasecmp(t1, "FINAL") == 0 || strcasecmp(t1, "MATCH") == 0) {
        out->kind = SS_RULE_FINAL;
        return parse_action(t2, &out->action);
    }
    if (!t3) {
        return -1;
    }
    t3 = trim_ws(t3);
    if (parse_action(t3, &out->action) != 0) {
        return -1;
    }

    if (strcasecmp(t1, "DOMAIN") == 0) {
        out->kind = SS_RULE_DOMAIN_EXACT;
        snprintf(out->pattern, sizeof(out->pattern), "%s", t2);
        return 0;
    }
    if (strcasecmp(t1, "DOMAIN-SUFFIX") == 0) {
        out->kind = SS_RULE_DOMAIN_SUFFIX;
        if (t2[0] == '.') t2++;
        snprintf(out->pattern, sizeof(out->pattern), "%s", t2);
        return 0;
    }
    if (strcasecmp(t1, "DOMAIN-KEYWORD") == 0) {
        out->kind = SS_RULE_DOMAIN_KEYWORD;
        for (size_t i = 0; t2[i] && i + 1 < sizeof(out->pattern); i++) {
            out->pattern[i] = (char)tolower((unsigned char)t2[i]);
            out->pattern[i + 1] = '\0';
        }
        return 0;
    }
    if (strcasecmp(t1, "IP-CIDR") == 0) {
        char *slash = strchr(t2, '/');
        if (!slash) return -1;
        *slash = '\0';
        long pfx = strtol(slash + 1, NULL, 10);
        if (pfx < 0 || pfx > 32 || inet_pton(AF_INET, t2, &out->v4_net) != 1) {
            return -1;
        }
        out->kind = SS_RULE_IPV4_CIDR;
        out->v4_mask = (pfx == 0) ? 0 : (~0U << (32 - pfx));
        return 0;
    }
    if (strcasecmp(t1, "IP-CIDR6") == 0) {
        char *slash = strchr(t2, '/');
        if (!slash) return -1;
        *slash = '\0';
        long pfx = strtol(slash + 1, NULL, 10);
        if (pfx < 0 || pfx > 128 || inet_pton(AF_INET6, t2, &out->v6_net) != 1) {
            return -1;
        }
        out->kind = SS_RULE_IPV6_CIDR;
        out->v6_prefix = (uint8_t)pfx;
        return 0;
    }
    return -1;
}

void ss_router_update_server(ss_router_t *r, const ss_node_t *node) {
    if (!r || !node) {
        return;
    }
    r->has_resolved_server_v4 = false;
    r->has_resolved_server_v6 = false;
    ss_addr_set_host_port(&r->remote_server_addr, node->server, node->server_port);

    if (r->remote_server_addr.atyp == SS_ATYP_IPV4) {
        r->has_resolved_server_v4 = true;
        r->resolved_server_v4 = r->remote_server_addr.u.ipv4;
    } else if (r->remote_server_addr.atyp == SS_ATYP_IPV6) {
        r->has_resolved_server_v6 = true;
        r->resolved_server_v6 = r->remote_server_addr.u.ipv6;
    } else {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(node->server, NULL, &hints, &res) == 0) {
            for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
                if (ai->ai_family == AF_INET && !r->has_resolved_server_v4) {
                    r->resolved_server_v4 = ((struct sockaddr_in *)ai->ai_addr)->sin_addr;
                    r->has_resolved_server_v4 = true;
                } else if (ai->ai_family == AF_INET6 && !r->has_resolved_server_v6) {
                    r->resolved_server_v6 = ((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr;
                    r->has_resolved_server_v6 = true;
                }
            }
            freeaddrinfo(res);
        }
    }
}

int ss_router_init(ss_router_t *r, const ss_config_t *cfg) {
    if (!r || !cfg) {
        return -1;
    }
    memset(r, 0, sizeof(*r));
    r->mode = cfg->mode;
    r->final_action = SS_ACTION_PROXY;

    const ss_node_t *active = ss_config_active_node(cfg);
    if (active) {
        ss_router_update_server(r, active);
    }

    for (size_t i = 0; i < cfg->rule_count && r->rule_count < SS2022_MAX_RULES; i++) {
        ss_compiled_rule_t cr;
        if (compile_one_rule(cfg->rules[i], &cr) == 0) {
            if (cr.kind == SS_RULE_FINAL) {
                r->final_action = cr.action;
            } else {
                r->rules[r->rule_count++] = cr;
            }
        } else {
            LOG_WARN("Ignoring malformed routing rule: '%s'", cfg->rules[i]);
        }
    }
    return 0;
}

void ss_router_set_mode(ss_router_t *r, ss_route_mode_t mode) {
    if (r) {
        r->mode = mode;
    }
}

static bool matches_remote_ss_server(const ss_router_t *r, const ss_addr_t *target) {
    /* Only bypass exact server endpoint (host + port) so loopback test targets on other ports can still be proxied! */
    if (target->port != r->remote_server_addr.port) {
        return false;
    }
    if (target->atyp == SS_ATYP_DOMAIN && r->remote_server_addr.atyp == SS_ATYP_DOMAIN) {
        return strcasecmp(target->u.domain, r->remote_server_addr.u.domain) == 0;
    }
    if (target->atyp == SS_ATYP_IPV4 && r->has_resolved_server_v4) {
        return target->u.ipv4.s_addr == r->resolved_server_v4.s_addr;
    }
    if (target->atyp == SS_ATYP_IPV6 && r->has_resolved_server_v6) {
        return memcmp(&target->u.ipv6, &r->resolved_server_v6, 16) == 0;
    }
    return false;
}

ss_route_action_t ss_router_decide(const ss_router_t *r, const ss_addr_t *target) {
    if (!r || !target) {
        return SS_ACTION_DIRECT;
    }
    if (matches_remote_ss_server(r, target)) {
        return SS_ACTION_DIRECT;
    }
    if (r->mode == SS_MODE_DIRECT) {
        return SS_ACTION_DIRECT;
    }

    /* Evaluate explicit user rules first when in RULE or PAC mode */
    if (r->mode == SS_MODE_RULE || r->mode == SS_MODE_PAC) {
        char lower_dom[SS2022_MAX_DOMAIN_LEN + 1];
        if (target->atyp == SS_ATYP_DOMAIN) {
            size_t i = 0;
            for (; target->u.domain[i] && i < SS2022_MAX_DOMAIN_LEN; i++) {
                lower_dom[i] = (char)tolower((unsigned char)target->u.domain[i]);
            }
            lower_dom[i] = '\0';
        }

        for (size_t i = 0; i < r->rule_count; i++) {
            const ss_compiled_rule_t *cr = &r->rules[i];
            switch (cr->kind) {
                case SS_RULE_DOMAIN_EXACT:
                    if (target->atyp == SS_ATYP_DOMAIN && strcasecmp(target->u.domain, cr->pattern) == 0) {
                        return cr->action;
                    }
                    break;
                case SS_RULE_DOMAIN_SUFFIX:
                    if (target->atyp == SS_ATYP_DOMAIN && domain_ends_with_ci(target->u.domain, cr->pattern)) {
                        return cr->action;
                    }
                    break;
                case SS_RULE_DOMAIN_KEYWORD:
                    if (target->atyp == SS_ATYP_DOMAIN && strstr(lower_dom, cr->pattern) != NULL) {
                        return cr->action;
                    }
                    break;
                case SS_RULE_IPV4_CIDR:
                    if (target->atyp == SS_ATYP_IPV4) {
                        uint32_t v = ntohl(target->u.ipv4.s_addr);
                        uint32_t n = ntohl(cr->v4_net.s_addr);
                        if ((v & cr->v4_mask) == (n & cr->v4_mask)) {
                            return cr->action;
                        }
                    }
                    break;
                case SS_RULE_IPV6_CIDR:
                    if (target->atyp == SS_ATYP_IPV6 &&
                        ipv6_in_cidr(&target->u.ipv6, &cr->v6_net, cr->v6_prefix)) {
                        return cr->action;
                    }
                    break;
                default:
                    break;
            }
        }
        if (ss_router_is_private_or_loopback(target)) {
            return SS_ACTION_DIRECT;
        }
        return r->final_action;
    }

    /* GLOBAL mode: bypass LAN/loopback unless explicitly directed via env SS2022_PROXY_LOOPBACK=1 (for local E2E testing) */
    const char *proxy_loop = getenv("SS2022_PROXY_LOOPBACK");
    if (!(proxy_loop && strcmp(proxy_loop, "1") == 0)) {
        if (ss_router_is_private_or_loopback(target)) {
            return SS_ACTION_DIRECT;
        }
    }
    return SS_ACTION_PROXY;
}

static void js_escape_lower(const char *in, char *out, size_t cap) {
    if (!out || cap == 0) return;
    size_t j = 0;
    for (size_t i = 0; in && in[i] != '\0' && j + 1 < cap; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '\\' || c == '"' || c == '\'') {
            if (j + 2 >= cap) break;
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c == '\n') {
            if (j + 2 >= cap) break;
            out[j++] = '\\';
            out[j++] = 'n';
        } else if (c == '\r') {
            if (j + 2 >= cap) break;
            out[j++] = '\\';
            out[j++] = 'r';
        } else if (c == '\t') {
            if (j + 2 >= cap) break;
            out[j++] = '\\';
            out[j++] = 't';
        } else if (c < 0x20 || c == 0x7F) {
            if (j + 4 >= cap) break;
            static const char hex[] = "0123456789abcdef";
            out[j++] = '\\';
            out[j++] = 'x';
            out[j++] = hex[c >> 4];
            out[j++] = hex[c & 0x0F];
        } else {
            out[j++] = (char)tolower(c);
        }
    }
    out[j] = '\0';
}

int ss_router_generate_pac(const ss_router_t *r,
                           uint16_t mixed_port,
                           uint16_t socks_port,
                           ss_buf_t *out_pac) {
    if (!r || !out_pac) {
        return -1;
    }
    ss_buf_reset(out_pac);
    char hdr[1024];
    if (socks_port > 0) {
        snprintf(hdr, sizeof(hdr),
                 "function FindProxyForURL(url, host) {\n"
                 "  var proxy = \"SOCKS5 127.0.0.1:%u; SOCKS 127.0.0.1:%u; PROXY 127.0.0.1:%u; DIRECT\";\n"
                 "  var direct = \"DIRECT\";\n"
                 "  host = host.toLowerCase();\n"
                 "  if (isPlainHostName(host) || host === \"localhost\" || host === \"127.0.0.1\" || host === \"::1\" ||\n"
                 "      shExpMatch(host, \"*.local\") || shExpMatch(host, \"10.*\") ||\n"
                 "      shExpMatch(host, \"192.168.*\") || shExpMatch(host, \"172.16.*\")) {\n"
                 "    return direct;\n"
                 "  }\n",
                 socks_port, socks_port, mixed_port);
    } else {
        snprintf(hdr, sizeof(hdr),
                 "function FindProxyForURL(url, host) {\n"
                 "  var proxy = \"PROXY 127.0.0.1:%u; DIRECT\";\n"
                 "  var direct = \"DIRECT\";\n"
                 "  host = host.toLowerCase();\n"
                 "  if (isPlainHostName(host) || host === \"localhost\" || host === \"127.0.0.1\" || host === \"::1\" ||\n"
                 "      shExpMatch(host, \"*.local\")) {\n"
                 "    return direct;\n"
                 "  }\n",
                 mixed_port);
    }
    ss_buf_append(out_pac, hdr, strlen(hdr));

    if (r->mode == SS_MODE_DIRECT) {
        const char *ret_dir = "  return direct;\n}\n";
        ss_buf_append(out_pac, ret_dir, strlen(ret_dir));
        return 0;
    }

    for (size_t i = 0; i < r->rule_count; i++) {
        const ss_compiled_rule_t *cr = &r->rules[i];
        const char *act_js = (cr->action == SS_ACTION_DIRECT) ? "direct" :
                             (cr->action == SS_ACTION_REJECT) ? "\"PROXY 127.0.0.1:65535\"" : "proxy";
        char esc[512];
        char line[1200];
        js_escape_lower(cr->pattern, esc, sizeof(esc));
        if (cr->kind == SS_RULE_DOMAIN_EXACT) {
            snprintf(line, sizeof(line), "  if (host === \"%s\") return %s;\n", esc, act_js);
            ss_buf_append(out_pac, line, strlen(line));
        } else if (cr->kind == SS_RULE_DOMAIN_SUFFIX) {
            snprintf(line, sizeof(line),
                     "  if (host === \"%s\" || dnsDomainIs(host, \".%s\")) return %s;\n",
                     esc, esc, act_js);
            ss_buf_append(out_pac, line, strlen(line));
        } else if (cr->kind == SS_RULE_DOMAIN_KEYWORD) {
            snprintf(line, sizeof(line), "  if (host.indexOf(\"%s\") !== -1) return %s;\n", esc, act_js);
            ss_buf_append(out_pac, line, strlen(line));
        }
    }

    const char *final_js = (r->mode == SS_MODE_GLOBAL || r->final_action == SS_ACTION_PROXY)
                               ? "  return proxy;\n}\n"
                               : "  return direct;\n}\n";
    ss_buf_append(out_pac, final_js, strlen(final_js));
    return 0;
}
