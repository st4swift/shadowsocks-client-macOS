#ifndef SS2022_CONFIG_H
#define SS2022_CONFIG_H

#include "ss2022.h"

#define SS2022_MAX_NODES 32
#define SS2022_MAX_RULES 512

typedef enum {
    SS_CIPHER_NONE = 0,
    SS_CIPHER_2022_BLAKE3_AES_128_GCM       = 1,
    SS_CIPHER_2022_BLAKE3_AES_256_GCM       = 2,
    SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305 = 3,
} ss_cipher_type_t;

typedef enum {
    SS_MODE_GLOBAL = 0,
    SS_MODE_RULE   = 1,
    SS_MODE_PAC    = 2,
    SS_MODE_DIRECT = 3,
} ss_route_mode_t;

typedef struct {
    char name[64];
    char server[SS2022_MAX_DOMAIN_LEN + 1];
    uint16_t server_port;
    char method[48];
    ss_cipher_type_t cipher;
    char password[512];
    size_t key_len;
    size_t salt_len;
    size_t psk_count;
    uint8_t psks[SS2022_MAX_PSK_CHAIN][32];
} ss_node_t;

typedef struct {
    ss_node_t nodes[SS2022_MAX_NODES];
    size_t node_count;
    size_t active_node;

    char local_address[64];
    bool allow_lan;
    bool enable_ipv6_inbound;
    uint16_t mixed_port;
    uint16_t socks_port;
    uint32_t timeout_sec;

    ss_route_mode_t mode;
    bool system_proxy;
    bool system_proxy_pac;
    bool enable_tun;

    char dns_remote[64];
    char dns_direct[64];
    char state_dir[512];
    char config_path[512];

    size_t rule_count;
    char rules[SS2022_MAX_RULES][256];
} ss_config_t;

ss_cipher_type_t ss_cipher_from_name(const char *name, size_t *key_len, size_t *salt_len);
const char *ss_cipher_to_name(ss_cipher_type_t cipher);
const char *ss_mode_to_name(ss_route_mode_t mode);
int ss_mode_from_name(const char *name, ss_route_mode_t *out);

void ss_config_init_defaults(ss_config_t *cfg);
int  ss_node_validate_and_parse_keys(ss_node_t *node, char *err, size_t err_len);
int  ss_config_load_file(ss_config_t *cfg, const char *path, char *err, size_t err_len);
int  ss_config_save_file(const ss_config_t *cfg, const char *path, char *err, size_t err_len);
int  ss_config_parse_uri(const char *uri, ss_node_t *out_node, char *err, size_t err_len);
int  ss_config_add_or_replace_node(ss_config_t *cfg, const ss_node_t *node);
const ss_node_t *ss_config_active_node(const ss_config_t *cfg);
int  ss_config_ensure_state_dir(const ss_config_t *cfg);

#endif /* SS2022_CONFIG_H */
