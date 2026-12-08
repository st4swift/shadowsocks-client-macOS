#ifndef SS2022_TUN_FAKEDNS_H
#define SS2022_TUN_FAKEDNS_H

#include "router/router.h"

/* 198.18.0.0/15 Fake-IP pool:
   198.18.0.1 = utun local IP & DNS address
   198.18.0.2 .. 198.18.63.255 = 16382 O(1)-indexed Fake-IP slots */
#define SS_FAKEIP_BASE_HOST   0xC6120002U
#define SS_FAKEIP_GATEWAY_STR "198.18.0.1"
#define SS_FAKEIP_POOL_SIZE   16382

typedef struct ss_fakedns ss_fakedns_t;

ss_fakedns_t *ss_fakedns_create(ss_router_t *router);
void ss_fakedns_destroy(ss_fakedns_t *dns);

/* Allocates or returns existing 198.18.x.y Fake-IP for domain */
struct in_addr ss_fakedns_alloc_or_get(ss_fakedns_t *dns, const char *domain);

/* O(1) reverse lookup: returns true and writes domain if fake_ip is an active Fake-IP */
bool ss_fakedns_lookup_ip(struct in_addr fake_ip, char *out_domain, size_t out_cap, void *ctx);

/* Processes a raw DNS UDP payload.
   Returns:
    >0 : DNS response length written into out_resp (Fake-IP A record or synthetic NODATA for AAAA/HTTPS)
     0 : Domain routes DIRECT (or unsupported query) — caller should forward DNS query upstream
    -1 : Malformed DNS packet (drop) */
ssize_t ss_fakedns_handle_query(ss_fakedns_t *dns,
                                const uint8_t *query,
                                size_t query_len,
                                uint8_t *out_resp,
                                size_t out_cap);

#endif /* SS2022_TUN_FAKEDNS_H */
