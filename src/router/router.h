#ifndef SS2022_ROUTER_H
#define SS2022_ROUTER_H

#include "config/config.h"

typedef enum {
    SS_ACTION_PROXY  = 0,
    SS_ACTION_DIRECT = 1,
    SS_ACTION_REJECT = 2,
} ss_route_action_t;

typedef enum {
    SS_RULE_DOMAIN_EXACT = 0,
    SS_RULE_DOMAIN_SUFFIX,
    SS_RULE_DOMAIN_KEYWORD,
    SS_RULE_IPV4_CIDR,
    SS_RULE_IPV6_CIDR,
    SS_RULE_FINAL,
} ss_rule_kind_t;

typedef struct {
    ss_rule_kind_t kind;
    ss_route_action_t action;
    char pattern[SS2022_MAX_DOMAIN_LEN + 1];
    struct in_addr v4_net;
    uint32_t v4_mask; /* host byte order */
    struct in6_addr v6_net;
    uint8_t v6_prefix;
} ss_compiled_rule_t;

typedef struct {
    ss_route_mode_t mode;
    ss_addr_t remote_server_addr;
    bool has_resolved_server_v4;
    struct in_addr resolved_server_v4;
    bool has_resolved_server_v6;
    struct in6_addr resolved_server_v6;

    size_t rule_count;
    ss_compiled_rule_t rules[SS2022_MAX_RULES];
    ss_route_action_t final_action;
} ss_router_t;

int  ss_router_init(ss_router_t *r, const ss_config_t *cfg);
void ss_router_set_mode(ss_router_t *r, ss_route_mode_t mode);
void ss_router_update_server(ss_router_t *r, const ss_node_t *node);
bool ss_router_is_private_or_loopback(const ss_addr_t *target);
ss_route_action_t ss_router_decide(const ss_router_t *r, const ss_addr_t *target);
const char *ss_route_action_name(ss_route_action_t act);

/* Generates a PAC script reflecting current mixed_port, socks_port, and rule table */
int  ss_router_generate_pac(const ss_router_t *r,
                            uint16_t mixed_port,
                            uint16_t socks_port,
                            ss_buf_t *out_pac);

#endif /* SS2022_ROUTER_H */
