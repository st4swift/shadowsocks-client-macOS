#include "ss2022.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

int ss_addr_from_sockaddr(ss_addr_t *out, const struct sockaddr *sa) {
    if (!out || !sa) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        out->atyp = SS_ATYP_IPV4;
        out->u.ipv4 = sin->sin_addr;
        out->port = ntohs(sin->sin_port);
        return 0;
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        out->atyp = SS_ATYP_IPV6;
        out->u.ipv6 = sin6->sin6_addr;
        out->port = ntohs(sin6->sin6_port);
        return 0;
    }
    return -1;
}

int ss_addr_to_sockaddr(const ss_addr_t *addr, struct sockaddr_storage *ss, socklen_t *ss_len) {
    if (!addr || !ss || !ss_len) {
        return -1;
    }
    memset(ss, 0, sizeof(*ss));
    if (addr->atyp == SS_ATYP_IPV4) {
        struct sockaddr_in *sin = (struct sockaddr_in *)ss;
        sin->sin_len = sizeof(*sin);
        sin->sin_family = AF_INET;
        sin->sin_addr = addr->u.ipv4;
        sin->sin_port = htons(addr->port);
        *ss_len = sizeof(*sin);
        return 0;
    } else if (addr->atyp == SS_ATYP_IPV6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
        sin6->sin6_len = sizeof(*sin6);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = addr->u.ipv6;
        sin6->sin6_port = htons(addr->port);
        *ss_len = sizeof(*sin6);
        return 0;
    }
    return -1;
}

int ss_addr_set_host_port(ss_addr_t *out, const char *host, uint16_t port) {
    if (!out || !host || host[0] == '\0') {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->port = port;

    char clean[SS2022_MAX_DOMAIN_LEN + 3];
    size_t hlen = strlen(host);
    if (hlen >= 2 && host[0] == '[' && host[hlen - 1] == ']') {
        if (hlen - 2 > SS2022_MAX_DOMAIN_LEN) {
            return -1;
        }
        memcpy(clean, host + 1, hlen - 2);
        clean[hlen - 2] = '\0';
        host = clean;
    }

    if (inet_pton(AF_INET, host, &out->u.ipv4) == 1) {
        out->atyp = SS_ATYP_IPV4;
        return 0;
    }
    if (inet_pton(AF_INET6, host, &out->u.ipv6) == 1) {
        out->atyp = SS_ATYP_IPV6;
        return 0;
    }
    size_t dlen = strlen(host);
    if (dlen == 0 || dlen > SS2022_MAX_DOMAIN_LEN) {
        return -1;
    }
    out->atyp = SS_ATYP_DOMAIN;
    memcpy(out->u.domain, host, dlen + 1);
    return 0;
}

int ss_addr_parse_hostport(ss_addr_t *out, const char *hostport, uint16_t default_port) {
    if (!out || !hostport || hostport[0] == '\0') {
        return -1;
    }
    char host[SS2022_MAX_DOMAIN_LEN + 4];
    uint16_t port = default_port;

    if (hostport[0] == '[') {
        const char *rb = strchr(hostport, ']');
        if (!rb) {
            return -1;
        }
        size_t len = (size_t)(rb - (hostport + 1));
        if (len == 0 || len > SS2022_MAX_DOMAIN_LEN) {
            return -1;
        }
        memcpy(host, hostport + 1, len);
        host[len] = '\0';
        if (rb[1] == ':') {
            long p = strtol(rb + 2, NULL, 10);
            if (p <= 0 || p > 65535) {
                return -1;
            }
            port = (uint16_t)p;
        } else if (rb[1] != '\0') {
            return -1;
        }
        return ss_addr_set_host_port(out, host, port);
    }

    /* Count colons: >1 colons without brackets means raw IPv6 literal */
    int colons = 0;
    const char *last_colon = NULL;
    for (const char *p = hostport; *p; p++) {
        if (*p == ':') {
            colons++;
            last_colon = p;
        }
    }
    if (colons > 1) {
        struct in6_addr v6_test;
        if (inet_pton(AF_INET6, hostport, &v6_test) == 1) {
            return ss_addr_set_host_port(out, hostport, default_port);
        }
        /* Handle unbracketed IPv6:port (e.g. "2001:4860:482d:100:::443") sent by some HTTP CONNECT clients */
        if (last_colon && last_colon > hostport) {
            size_t len = (size_t)(last_colon - hostport);
            if (len <= SS2022_MAX_DOMAIN_LEN) {
                memcpy(host, hostport, len);
                host[len] = '\0';
                char *endp = NULL;
                long p = strtol(last_colon + 1, &endp, 10);
                if (endp && *endp == '\0' && p > 0 && p <= 65535 &&
                    inet_pton(AF_INET6, host, &v6_test) == 1) {
                    return ss_addr_set_host_port(out, host, (uint16_t)p);
                }
            }
        }
        return ss_addr_set_host_port(out, hostport, default_port);
    }
    if (colons == 1 && last_colon) {
        size_t len = (size_t)(last_colon - hostport);
        if (len == 0 || len > SS2022_MAX_DOMAIN_LEN) {
            return -1;
        }
        memcpy(host, hostport, len);
        host[len] = '\0';
        char *endp = NULL;
        long p = strtol(last_colon + 1, &endp, 10);
        if (!endp || *endp != '\0' || p <= 0 || p > 65535) {
            return -1;
        }
        port = (uint16_t)p;
        return ss_addr_set_host_port(out, host, port);
    }
    return ss_addr_set_host_port(out, hostport, default_port);
}

void ss_addr_format(const ss_addr_t *addr, char *buf, size_t buf_len) {
    if (!addr || !buf || buf_len == 0) {
        return;
    }
    char ip[INET6_ADDRSTRLEN];
    switch (addr->atyp) {
        case SS_ATYP_IPV4:
            inet_ntop(AF_INET, &addr->u.ipv4, ip, sizeof(ip));
            snprintf(buf, buf_len, "%s:%u", ip, addr->port);
            break;
        case SS_ATYP_IPV6:
            inet_ntop(AF_INET6, &addr->u.ipv6, ip, sizeof(ip));
            snprintf(buf, buf_len, "[%s]:%u", ip, addr->port);
            break;
        case SS_ATYP_DOMAIN:
            snprintf(buf, buf_len, "%s:%u", addr->u.domain, addr->port);
            break;
        default:
            snprintf(buf, buf_len, "<invalid>");
            break;
    }
}

int ss_addr_encode_socks(const ss_addr_t *addr, uint8_t *out, size_t out_cap) {
    if (!addr || !out) {
        return -1;
    }
    if (addr->atyp == SS_ATYP_IPV4) {
        if (out_cap < 1 + 4 + 2) {
            return -1;
        }
        out[0] = SS_ATYP_IPV4;
        memcpy(out + 1, &addr->u.ipv4, 4);
        ss_write_u16be(out + 5, addr->port);
        return 7;
    } else if (addr->atyp == SS_ATYP_IPV6) {
        if (out_cap < 1 + 16 + 2) {
            return -1;
        }
        out[0] = SS_ATYP_IPV6;
        memcpy(out + 1, &addr->u.ipv6, 16);
        ss_write_u16be(out + 17, addr->port);
        return 19;
    } else if (addr->atyp == SS_ATYP_DOMAIN) {
        size_t dlen = strlen(addr->u.domain);
        if (dlen == 0 || dlen > 255 || out_cap < 1 + 1 + dlen + 2) {
            return -1;
        }
        out[0] = SS_ATYP_DOMAIN;
        out[1] = (uint8_t)dlen;
        memcpy(out + 2, addr->u.domain, dlen);
        ss_write_u16be(out + 2 + dlen, addr->port);
        return (int)(4 + dlen);
    }
    return -1;
}

int ss_addr_decode_socks(ss_addr_t *out, const uint8_t *in, size_t in_len) {
    if (!out || !in || in_len < 4) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    uint8_t atyp = in[0];
    if (atyp == SS_ATYP_IPV4) {
        if (in_len < 7) {
            return -1;
        }
        out->atyp = SS_ATYP_IPV4;
        memcpy(&out->u.ipv4, in + 1, 4);
        out->port = ss_read_u16be(in + 5);
        return 7;
    } else if (atyp == SS_ATYP_IPV6) {
        if (in_len < 19) {
            return -1;
        }
        out->atyp = SS_ATYP_IPV6;
        memcpy(&out->u.ipv6, in + 1, 16);
        out->port = ss_read_u16be(in + 17);
        return 19;
    } else if (atyp == SS_ATYP_DOMAIN) {
        uint8_t dlen = in[1];
        if (dlen == 0 || in_len < (size_t)(4 + dlen)) {
            return -1;
        }
        out->atyp = SS_ATYP_DOMAIN;
        memcpy(out->u.domain, in + 2, dlen);
        out->u.domain[dlen] = '\0';
        out->port = ss_read_u16be(in + 2 + dlen);
        return 4 + (int)dlen;
    }
    return -1;
}

bool ss_addr_equal(const ss_addr_t *a, const ss_addr_t *b) {
    if (!a || !b || a->atyp != b->atyp || a->port != b->port) {
        return false;
    }
    switch (a->atyp) {
        case SS_ATYP_IPV4:
            return memcmp(&a->u.ipv4, &b->u.ipv4, 4) == 0;
        case SS_ATYP_IPV6:
            return memcmp(&a->u.ipv6, &b->u.ipv6, 16) == 0;
        case SS_ATYP_DOMAIN:
            return strcasecmp(a->u.domain, b->u.domain) == 0;
        default:
            return false;
    }
}

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

int ss_base64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap) {
    if (!in || !out) {
        return -1;
    }
    uint32_t acc = 0;
    int bits = 0;
    size_t out_len = 0;
    for (size_t i = 0; i < in_len; i++) {
        char c = in[i];
        if (c == '=' || isspace((unsigned char)c)) {
            if (c == '=') {
                break;
            }
            continue;
        }
        int v = b64_val(c);
        if (v < 0) {
            return -1;
        }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (out_len >= out_cap) {
                return -1;
            }
            out[out_len++] = (uint8_t)((acc >> bits) & 0xFF);
        }
    }
    return (int)out_len;
}

int ss_base64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t needed = ((in_len + 2) / 3) * 4 + 1;
    if (!in || !out || out_cap < needed) {
        return -1;
    }
    size_t j = 0;
    for (size_t i = 0; i < in_len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < in_len) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < in_len) v |= (uint32_t)in[i + 2];
        out[j++] = tbl[(v >> 18) & 0x3F];
        out[j++] = tbl[(v >> 12) & 0x3F];
        out[j++] = (i + 1 < in_len) ? tbl[(v >> 6) & 0x3F] : '=';
        out[j++] = (i + 2 < in_len) ? tbl[v & 0x3F] : '=';
    }
    out[j] = '\0';
    return (int)j;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int ss_percent_decode(const char *in, char *out, size_t out_cap) {
    if (!in || !out || out_cap == 0) {
        return -1;
    }
    size_t j = 0;
    for (size_t i = 0; in[i] != '\0'; i++) {
        if (j + 1 >= out_cap) {
            return -1;
        }
        if (in[i] == '%' && in[i + 1] && in[i + 2]) {
            int hi = hex_val(in[i + 1]);
            int lo = hex_val(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out[j++] = (char)((hi << 4) | lo);
                i += 2;
                continue;
            }
        }
        out[j++] = in[i];
    }
    out[j] = '\0';
    return (int)j;
}
