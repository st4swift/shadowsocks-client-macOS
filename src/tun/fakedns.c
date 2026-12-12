#include "tun/fakedns.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define SS_REAL_IP_CACHE_SIZE 2048

typedef struct {
    bool in_use;
    char domain[SS2022_MAX_DOMAIN_LEN + 1];
} fakeip_slot_t;

typedef struct {
    bool in_use;
    uint32_t ip_nbo;
    uint64_t expires_ms;
    char domain[SS2022_MAX_DOMAIN_LEN + 1];
} real_ip_slot_t;

struct ss_fakedns {
    ss_router_t *router;
    uint32_t cursor;
    ss_fakeip_in_use_fn in_use_cb;
    void *in_use_ctx;
    fakeip_slot_t slots[SS_FAKEIP_POOL_SIZE];
    uint32_t real_ip_cursor;
    real_ip_slot_t real_ips[SS_REAL_IP_CACHE_SIZE];
};

ss_fakedns_t *ss_fakedns_create(ss_router_t *router) {
    ss_fakedns_t *dns = (ss_fakedns_t *)calloc(1, sizeof(*dns));
    if (!dns) return NULL;
    dns->router = router;
    dns->cursor = 0;
    return dns;
}

void ss_fakedns_destroy(ss_fakedns_t *dns) {
    if (dns) {
        free(dns);
    }
}

void ss_fakedns_set_in_use_cb(ss_fakedns_t *dns, ss_fakeip_in_use_fn cb, void *ctx) {
    if (!dns) return;
    dns->in_use_cb = cb;
    dns->in_use_ctx = ctx;
}

static void normalize_domain(const char *in, char *out, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; in[i] != '\0' && j + 1 < cap; i++) {
        out[j++] = (char)tolower((unsigned char)in[i]);
    }
    while (j > 0 && out[j - 1] == '.') {
        j--;
    }
    out[j] = '\0';
}

static uint32_t fnv1a_domain(const char *s) {
    uint32_t h = 2166136261U;
    for (; *s; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619U;
    }
    return h;
}

struct in_addr ss_fakedns_alloc_or_get(ss_fakedns_t *dns, const char *raw_domain) {
    struct in_addr res = { .s_addr = 0 };
    if (!dns || !raw_domain || raw_domain[0] == '\0') {
        return res;
    }
    char dom[SS2022_MAX_DOMAIN_LEN + 1];
    normalize_domain(raw_domain, dom, sizeof(dom));
    if (dom[0] == '\0') {
        return res;
    }

    /* Probe up to 16 hashed positions first for fast stable mapping, then fall back to ring cursor */
    uint32_t base = fnv1a_domain(dom) % SS_FAKEIP_POOL_SIZE;
    for (uint32_t step = 0; step < 16; step++) {
        uint32_t idx = (base + step) % SS_FAKEIP_POOL_SIZE;
        if (dns->slots[idx].in_use && strcmp(dns->slots[idx].domain, dom) == 0) {
            res.s_addr = htonl(SS_FAKEIP_BASE_HOST + idx);
            return res;
        }
        if (!dns->slots[idx].in_use) {
            dns->slots[idx].in_use = true;
            snprintf(dns->slots[idx].domain, sizeof(dns->slots[idx].domain), "%s", dom);
            res.s_addr = htonl(SS_FAKEIP_BASE_HOST + idx);
            return res;
        }
    }

    /* Evict next ring cursor slot, skipping Fake-IPs still referenced by active TCP/UDP flows */
    uint32_t chosen = dns->cursor % SS_FAKEIP_POOL_SIZE;
    for (uint32_t tries = 0; tries < SS_FAKEIP_POOL_SIZE; tries++) {
        uint32_t idx = (dns->cursor + tries) % SS_FAKEIP_POOL_SIZE;
        struct in_addr cand = { .s_addr = htonl(SS_FAKEIP_BASE_HOST + idx) };
        if (dns->slots[idx].in_use && dns->in_use_cb && dns->in_use_cb(cand, dns->in_use_ctx)) {
            continue;
        }
        chosen = idx;
        break;
    }
    dns->cursor = (chosen + 1) % SS_FAKEIP_POOL_SIZE;
    dns->slots[chosen].in_use = true;
    snprintf(dns->slots[chosen].domain, sizeof(dns->slots[chosen].domain), "%s", dom);
    res.s_addr = htonl(SS_FAKEIP_BASE_HOST + chosen);
    return res;
}

bool ss_fakedns_lookup_ip(struct in_addr fake_ip, char *out_domain, size_t out_cap, void *ctx) {
    ss_fakedns_t *dns = (ss_fakedns_t *)ctx;
    if (!dns || !out_domain || out_cap == 0) {
        return false;
    }
    uint32_t host_ip = ntohl(fake_ip.s_addr);
    if (host_ip < SS_FAKEIP_BASE_HOST) {
        return false;
    }
    uint32_t idx = host_ip - SS_FAKEIP_BASE_HOST;
    if (idx >= SS_FAKEIP_POOL_SIZE || !dns->slots[idx].in_use) {
        return false;
    }
    snprintf(out_domain, out_cap, "%s", dns->slots[idx].domain);
    return true;
}

/* Parses QNAME starting at query[12], returning offset right after QNAME (or 0 on error) */
static size_t parse_dns_qname(const uint8_t *pkt, size_t pkt_len, size_t start, char *out_name, size_t name_cap) {
    size_t pos = start;
    size_t out_pos = 0;
    while (pos < pkt_len) {
        uint8_t llen = pkt[pos++];
        if (llen == 0) {
            out_name[out_pos] = '\0';
            return pos;
        }
        /* Pointers or >63-byte labels in first QNAME are invalid */
        if ((llen & 0xC0) != 0 || llen > 63 || pos + llen > pkt_len) {
            return 0;
        }
        if (out_pos > 0) {
            if (out_pos + 1 >= name_cap) return 0;
            out_name[out_pos++] = '.';
        }
        if (out_pos + llen >= name_cap) {
            return 0;
        }
        for (uint8_t i = 0; i < llen; i++) {
            out_name[out_pos++] = (char)tolower(pkt[pos + i]);
        }
        pos += llen;
    }
    return 0;
}

/* Skips a DNS name (handling compression pointers) and returns offset after name, or 0 on error */
static size_t skip_dns_name(const uint8_t *pkt, size_t pkt_len, size_t start) {
    size_t pos = start;
    size_t steps = 0;
    while (pos < pkt_len && steps++ < 128) {
        uint8_t llen = pkt[pos];
        if (llen == 0) {
            return pos + 1;
        }
        if ((llen & 0xC0) == 0xC0) {
            if (pos + 2 > pkt_len) return 0;
            return pos + 2;
        }
        if ((llen & 0xC0) != 0 || llen > 63 || pos + 1 + llen > pkt_len) {
            return 0;
        }
        pos += 1 + llen;
    }
    return 0;
}

static void fakedns_store_real_ip(ss_fakedns_t *dns, uint32_t ip_nbo, const char *domain, uint32_t ttl_sec) {
    if (!dns || !domain || domain[0] == '\0' || ip_nbo == 0) return;
    /* Clamp TTL between 60s and 3600s so short-TTL CDN records remain routable during active sessions */
    if (ttl_sec < 60) ttl_sec = 60;
    if (ttl_sec > 3600) ttl_sec = 3600;
    uint64_t now = ss_now_ms();
    uint64_t exp = now + (uint64_t)ttl_sec * 1000ULL;

    real_ip_slot_t *free_slot = NULL;
    for (size_t i = 0; i < SS_REAL_IP_CACHE_SIZE; i++) {
        real_ip_slot_t *s = &dns->real_ips[i];
        if (s->in_use && s->ip_nbo == ip_nbo) {
            s->expires_ms = exp;
            snprintf(s->domain, sizeof(s->domain), "%s", domain);
            return;
        }
        if ((!s->in_use || s->expires_ms <= now) && !free_slot) {
            free_slot = s;
        }
    }
    if (!free_slot) {
        free_slot = &dns->real_ips[dns->real_ip_cursor % SS_REAL_IP_CACHE_SIZE];
        dns->real_ip_cursor = (dns->real_ip_cursor + 1) % SS_REAL_IP_CACHE_SIZE;
    }
    free_slot->in_use = true;
    free_slot->ip_nbo = ip_nbo;
    free_slot->expires_ms = exp;
    snprintf(free_slot->domain, sizeof(free_slot->domain), "%s", domain);
}

void ss_fakedns_record_dns_reply(ss_fakedns_t *dns, const uint8_t *resp, size_t resp_len) {
    if (!dns || !resp || resp_len < 17) return;
    uint16_t flags = ss_read_u16be(resp + 2);
    /* Must be a response (QR=1) with NOERROR (RCODE=0) */
    if ((flags & 0x8000) == 0 || (flags & 0x000F) != 0) return;

    uint16_t qdcount = ss_read_u16be(resp + 4);
    uint16_t ancount = ss_read_u16be(resp + 6);
    if (qdcount == 0 || ancount == 0) return;

    char qname[SS2022_MAX_DOMAIN_LEN + 1];
    size_t pos = parse_dns_qname(resp, resp_len, 12, qname, sizeof(qname));
    if (pos == 0 || pos + 4 > resp_len || qname[0] == '\0') return;
    pos += 4; /* Skip QTYPE + QCLASS of first question */

    for (uint16_t q = 1; q < qdcount; q++) {
        pos = skip_dns_name(resp, resp_len, pos);
        if (pos == 0 || pos + 4 > resp_len) return;
        pos += 4;
    }

    for (uint16_t a = 0; a < ancount; a++) {
        pos = skip_dns_name(resp, resp_len, pos);
        if (pos == 0 || pos + 10 > resp_len) return;
        uint16_t rtype = ss_read_u16be(resp + pos);
        uint16_t rclass = ss_read_u16be(resp + pos + 2);
        uint32_t rttl = ss_read_u32be(resp + pos + 4);
        uint16_t rdlen = ss_read_u16be(resp + pos + 8);
        pos += 10;
        if (pos + rdlen > resp_len) return;
        if (rtype == 1 && rclass == 1 && rdlen == 4) {
            uint32_t ip_nbo;
            memcpy(&ip_nbo, resp + pos, 4);
            fakedns_store_real_ip(dns, ip_nbo, qname, rttl);
        }
        pos += rdlen;
    }
}

bool ss_fakedns_lookup_real_ip(struct in_addr real_ip, char *out_domain, size_t out_cap, void *ctx) {
    ss_fakedns_t *dns = (ss_fakedns_t *)ctx;
    if (!dns || !out_domain || out_cap == 0) return false;
    uint64_t now = ss_now_ms();
    uint32_t ip_nbo = real_ip.s_addr;
    for (size_t i = 0; i < SS_REAL_IP_CACHE_SIZE; i++) {
        real_ip_slot_t *s = &dns->real_ips[i];
        if (s->in_use && s->ip_nbo == ip_nbo && s->expires_ms > now) {
            snprintf(out_domain, out_cap, "%s", s->domain);
            return true;
        }
    }
    return false;
}

ssize_t ss_fakedns_handle_query(ss_fakedns_t *dns,
                                const uint8_t *query,
                                size_t query_len,
                                uint8_t *out_resp,
                                size_t out_cap) {
    if (!dns || !query || !out_resp || query_len < 17) {
        return -1;
    }
    uint16_t flags = ss_read_u16be(query + 2);
    /* Must be standard query (QR == 0, OPCODE == 0) with QDCOUNT >= 1 */
    if ((flags & 0x8000) != 0 || ((flags >> 11) & 0x0F) != 0) {
        return -1;
    }
    uint16_t qdcount = ss_read_u16be(query + 4);
    if (qdcount == 0) {
        return -1;
    }

    char qname[SS2022_MAX_DOMAIN_LEN + 1];
    size_t after_name = parse_dns_qname(query, query_len, 12, qname, sizeof(qname));
    if (after_name == 0 || after_name + 4 > query_len || qname[0] == '\0') {
        return -1;
    }
    uint16_t qtype = ss_read_u16be(query + after_name);
    uint16_t qclass = ss_read_u16be(query + after_name + 2);
    size_t question_end = after_name + 4;
    size_t question_len = question_end - 12;

    if (qclass != 1) { /* IN */
        return 0;
    }

    ss_addr_t probe;
    if (ss_addr_set_host_port(&probe, qname, 443) != 0) {
        return 0;
    }
    /* If QNAME is actually an IP literal or local/private hostname, don't synthesize Fake-IP */
    if (probe.atyp != SS_ATYP_DOMAIN || ss_router_is_private_or_loopback(&probe)) {
        return 0;
    }

    ss_route_action_t act = ss_router_decide(dns->router, &probe);
    if (act == SS_ACTION_DIRECT) {
        return 0; /* Forward to real DNS */
    }

    if (act == SS_ACTION_REJECT) {
        /* Return NXDOMAIN (RCODE = 3) */
        if (out_cap < 12 + question_len) return -1;
        memcpy(out_resp, query, 12 + question_len);
        uint16_t rflags = 0x8183 | (flags & 0x0100);
        ss_write_u16be(out_resp + 2, rflags);
        ss_write_u16be(out_resp + 4, 1);
        ss_write_u16be(out_resp + 6, 0);
        ss_write_u16be(out_resp + 8, 0);
        ss_write_u16be(out_resp + 10, 0);
        return (ssize_t)(12 + question_len);
    }

    /* Domain routes via PROXY:
       - QTYPE == 1 (A): return Fake-IP 198.18.x.y (TTL=5)
       - QTYPE == 28 (AAAA) or 65 (HTTPS/SVCB): return empty NOERROR (NODATA) so macOS NSURLSession / Safari /
         Gemini / Antigravity Go resolver immediately connects via IPv4 Fake-IP without real-IP SVCB leakage! */
    if (qtype == 28 || qtype == 65) {
        if (out_cap < 12 + question_len) return -1;
        memcpy(out_resp, query, 12 + question_len);
        uint16_t rflags = 0x8180 | (flags & 0x0100);
        ss_write_u16be(out_resp + 2, rflags);
        ss_write_u16be(out_resp + 4, 1);
        ss_write_u16be(out_resp + 6, 0);
        ss_write_u16be(out_resp + 8, 0);
        ss_write_u16be(out_resp + 10, 0);
        return (ssize_t)(12 + question_len);
    }

    if (qtype == 1) {
        struct in_addr fake = ss_fakedns_alloc_or_get(dns, qname);
        if (fake.s_addr == 0 || out_cap < 12 + question_len + 16) {
            return -1;
        }
        memcpy(out_resp, query, 12 + question_len);
        uint16_t rflags = 0x8180 | (flags & 0x0100);
        ss_write_u16be(out_resp + 2, rflags);
        ss_write_u16be(out_resp + 4, 1); /* QDCOUNT = 1 */
        ss_write_u16be(out_resp + 6, 1); /* ANCOUNT = 1 */
        ss_write_u16be(out_resp + 8, 0);
        ss_write_u16be(out_resp + 10, 0);

        uint8_t *ans = out_resp + 12 + question_len;
        ans[0] = 0xC0; ans[1] = 0x0C;      /* Name pointer to offset 12 */
        ss_write_u16be(ans + 2, 1);        /* TYPE = A */
        ss_write_u16be(ans + 4, 1);        /* CLASS = IN */
        ss_write_u32be(ans + 6, 5);        /* TTL = 5 seconds */
        ss_write_u16be(ans + 10, 4);       /* RDLENGTH = 4 */
        memcpy(ans + 12, &fake.s_addr, 4); /* RDATA */
        return (ssize_t)(12 + question_len + 16);
    }

    return 0;
}
