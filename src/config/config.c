#include "config/config.h"

#include <errno.h>
#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

ss_cipher_type_t ss_cipher_from_name(const char *name, size_t *key_len, size_t *salt_len) {
    if (!name) {
        return SS_CIPHER_NONE;
    }
    if (strcasecmp(name, "2022-blake3-aes-128-gcm") == 0) {
        if (key_len)  *key_len = 16;
        if (salt_len) *salt_len = 16;
        return SS_CIPHER_2022_BLAKE3_AES_128_GCM;
    }
    if (strcasecmp(name, "2022-blake3-aes-256-gcm") == 0) {
        if (key_len)  *key_len = 32;
        if (salt_len) *salt_len = 32;
        return SS_CIPHER_2022_BLAKE3_AES_256_GCM;
    }
    if (strcasecmp(name, "2022-blake3-chacha20-poly1305") == 0) {
        if (key_len)  *key_len = 32;
        if (salt_len) *salt_len = 32;
        return SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305;
    }
    return SS_CIPHER_NONE;
}

const char *ss_cipher_to_name(ss_cipher_type_t cipher) {
    switch (cipher) {
        case SS_CIPHER_2022_BLAKE3_AES_128_GCM:       return "2022-blake3-aes-128-gcm";
        case SS_CIPHER_2022_BLAKE3_AES_256_GCM:       return "2022-blake3-aes-256-gcm";
        case SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305: return "2022-blake3-chacha20-poly1305";
        default:                                      return "unknown";
    }
}

const char *ss_mode_to_name(ss_route_mode_t mode) {
    switch (mode) {
        case SS_MODE_GLOBAL: return "global";
        case SS_MODE_RULE:   return "rule";
        case SS_MODE_PAC:    return "pac";
        case SS_MODE_DIRECT: return "direct";
        default:             return "global";
    }
}

int ss_mode_from_name(const char *name, ss_route_mode_t *out) {
    if (!name || !out) {
        return -1;
    }
    if (strcasecmp(name, "global") == 0) {
        *out = SS_MODE_GLOBAL;
        return 0;
    }
    if (strcasecmp(name, "rule") == 0 || strcasecmp(name, "rules") == 0) {
        *out = SS_MODE_RULE;
        return 0;
    }
    if (strcasecmp(name, "pac") == 0) {
        *out = SS_MODE_PAC;
        return 0;
    }
    if (strcasecmp(name, "direct") == 0) {
        *out = SS_MODE_DIRECT;
        return 0;
    }
    return -1;
}

void ss_config_init_defaults(ss_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->local_address, sizeof(cfg->local_address), "127.0.0.1");
    cfg->allow_lan = false;
    cfg->enable_ipv6_inbound = true;
    cfg->mixed_port = 7890;
    cfg->socks_port = 1080;
    cfg->timeout_sec = 300;
    cfg->mode = SS_MODE_GLOBAL;
    cfg->system_proxy = false;
    cfg->system_proxy_pac = false;
    cfg->enable_tun = false;
    snprintf(cfg->dns_remote, sizeof(cfg->dns_remote), "8.8.8.8:53");
    snprintf(cfg->dns_direct, sizeof(cfg->dns_direct), "223.5.5.5:53");

    const char *env_state = getenv("SS2022_STATE_DIR");
    if (env_state && env_state[0] != '\0') {
        snprintf(cfg->state_dir, sizeof(cfg->state_dir), "%s", env_state);
    } else {
        const char *home = getenv("HOME");
        if (home && home[0] != '\0') {
            snprintf(cfg->state_dir, sizeof(cfg->state_dir), "%s/.ss2022", home);
        } else {
            snprintf(cfg->state_dir, sizeof(cfg->state_dir), "/tmp/ss2022-%u", (unsigned)getuid());
        }
    }
}

int ss_node_validate_and_parse_keys(ss_node_t *node, char *err, size_t err_len) {
    if (!node) {
        return -1;
    }
    if (node->server[0] == '\0' || node->server_port == 0) {
        if (err) snprintf(err, err_len, "missing server or server_port");
        return -1;
    }
    /* Strip surrounding brackets if IPv6 literal was written as [::1] */
    size_t slen = strlen(node->server);
    if (slen >= 2 && node->server[0] == '[' && node->server[slen - 1] == ']') {
        memmove(node->server, node->server + 1, slen - 2);
        node->server[slen - 2] = '\0';
    }

    node->cipher = ss_cipher_from_name(node->method, &node->key_len, &node->salt_len);
    if (node->cipher == SS_CIPHER_NONE) {
        if (err) snprintf(err, err_len, "unsupported SIP022 cipher method: '%s'", node->method);
        return -1;
    }
    snprintf(node->method, sizeof(node->method), "%s", ss_cipher_to_name(node->cipher));

    if (node->password[0] == '\0') {
        if (err) snprintf(err, err_len, "missing base64 password/PSK");
        return -1;
    }

    char copy[sizeof(node->password)];
    snprintf(copy, sizeof(copy), "%s", node->password);
    node->psk_count = 0;

    char *saveptr = NULL;
    char *tok = strtok_r(copy, ":", &saveptr);
    while (tok) {
        if (node->psk_count >= SS2022_MAX_PSK_CHAIN) {
            if (err) snprintf(err, err_len, "too many chained PSKs (max %d)", SS2022_MAX_PSK_CHAIN);
            return -1;
        }
        uint8_t decoded[64];
        int dlen = ss_base64_decode(tok, strlen(tok), decoded, sizeof(decoded));
        if (dlen != (int)node->key_len) {
            if (err) {
                snprintf(err, err_len,
                         "invalid PSK #%zu length for %s: expected %zu bytes, got %d bytes",
                         node->psk_count + 1, node->method, node->key_len, dlen);
            }
            return -1;
        }
        memcpy(node->psks[node->psk_count], decoded, node->key_len);
        node->psk_count++;
        tok = strtok_r(NULL, ":", &saveptr);
    }

    if (node->psk_count == 0) {
        if (err) snprintf(err, err_len, "no valid PSK found in password");
        return -1;
    }
    if (node->psk_count > 1 && node->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        if (err) snprintf(err, err_len, "SIP023 multi-user EIH (iPSK:uPSK) requires an AES-based 2022 cipher");
        return -1;
    }
    if (node->name[0] == '\0') {
        snprintf(node->name, sizeof(node->name), "%s:%u", node->server, node->server_port);
    }
    return 0;
}

static int parse_node_json(struct json_object *jobj, ss_node_t *node, size_t idx, char *err, size_t err_len) {
    memset(node, 0, sizeof(*node));
    struct json_object *v = NULL;

    if (json_object_object_get_ex(jobj, "remarks", &v) && json_object_is_type(v, json_type_string)) {
        snprintf(node->name, sizeof(node->name), "%s", json_object_get_string(v));
    } else if (json_object_object_get_ex(jobj, "name", &v) && json_object_is_type(v, json_type_string)) {
        snprintf(node->name, sizeof(node->name), "%s", json_object_get_string(v));
    } else {
        snprintf(node->name, sizeof(node->name), "node-%zu", idx);
    }

    if (json_object_object_get_ex(jobj, "server", &v) && json_object_is_type(v, json_type_string)) {
        snprintf(node->server, sizeof(node->server), "%s", json_object_get_string(v));
    }
    if (json_object_object_get_ex(jobj, "server_port", &v)) {
        int port = json_object_get_int(v);
        if (port > 0 && port <= 65535) {
            node->server_port = (uint16_t)port;
        }
    }
    if (json_object_object_get_ex(jobj, "method", &v) && json_object_is_type(v, json_type_string)) {
        snprintf(node->method, sizeof(node->method), "%s", json_object_get_string(v));
    }
    if (json_object_object_get_ex(jobj, "password", &v) && json_object_is_type(v, json_type_string)) {
        snprintf(node->password, sizeof(node->password), "%s", json_object_get_string(v));
    }
    return ss_node_validate_and_parse_keys(node, err, err_len);
}

int ss_config_load_file(ss_config_t *cfg, const char *path, char *err, size_t err_len) {
    if (!cfg || !path) {
        return -1;
    }
    struct json_object *root = json_object_from_file(path);
    if (!root) {
        if (err) snprintf(err, err_len, "failed to read or parse JSON config '%s': %s",
                          path, json_util_get_last_err() ? json_util_get_last_err() : strerror(errno));
        return -1;
    }

    snprintf(cfg->config_path, sizeof(cfg->config_path), "%s", path);
    struct json_object *v = NULL;

    if (json_object_object_get_ex(root, "local_address", &v) && json_object_is_type(v, json_type_string)) {
        snprintf(cfg->local_address, sizeof(cfg->local_address), "%s", json_object_get_string(v));
        if (strcmp(cfg->local_address, "0.0.0.0") == 0 || strcmp(cfg->local_address, "::") == 0) {
            cfg->allow_lan = true;
        }
    }
    if (json_object_object_get_ex(root, "allow_lan", &v)) {
        cfg->allow_lan = json_object_get_boolean(v);
    }
    if (json_object_object_get_ex(root, "enable_ipv6_inbound", &v)) {
        cfg->enable_ipv6_inbound = json_object_get_boolean(v);
    }
    if (json_object_object_get_ex(root, "local_port", &v)) {
        cfg->mixed_port = (uint16_t)json_object_get_int(v);
    }
    if (json_object_object_get_ex(root, "mixed_port", &v)) {
        cfg->mixed_port = (uint16_t)json_object_get_int(v);
    }
    if (json_object_object_get_ex(root, "socks_port", &v)) {
        cfg->socks_port = (uint16_t)json_object_get_int(v);
    }
    if (json_object_object_get_ex(root, "timeout", &v)) {
        int t = json_object_get_int(v);
        if (t > 0) cfg->timeout_sec = (uint32_t)t;
    }
    if (json_object_object_get_ex(root, "mode", &v) && json_object_is_type(v, json_type_string)) {
        ss_mode_from_name(json_object_get_string(v), &cfg->mode);
    }
    if (json_object_object_get_ex(root, "system_proxy", &v)) {
        if (json_object_is_type(v, json_type_boolean)) {
            cfg->system_proxy = json_object_get_boolean(v);
        } else if (json_object_is_type(v, json_type_string)) {
            const char *s = json_object_get_string(v);
            if (strcasecmp(s, "pac") == 0) {
                cfg->system_proxy = true;
                cfg->system_proxy_pac = true;
            } else if (strcasecmp(s, "on") == 0 || strcasecmp(s, "global") == 0 || strcasecmp(s, "true") == 0) {
                cfg->system_proxy = true;
            }
        }
    }
    if (json_object_object_get_ex(root, "tun", &v) && json_object_is_type(v, json_type_boolean)) {
        cfg->enable_tun = json_object_get_boolean(v);
    }
    if (json_object_object_get_ex(root, "dns_remote", &v) && json_object_is_type(v, json_type_string)) {
        snprintf(cfg->dns_remote, sizeof(cfg->dns_remote), "%s", json_object_get_string(v));
    }
    if (json_object_object_get_ex(root, "dns_direct", &v) && json_object_is_type(v, json_type_string)) {
        snprintf(cfg->dns_direct, sizeof(cfg->dns_direct), "%s", json_object_get_string(v));
    }
    if (json_object_object_get_ex(root, "state_dir", &v) && json_object_is_type(v, json_type_string)) {
        snprintf(cfg->state_dir, sizeof(cfg->state_dir), "%s", json_object_get_string(v));
    }

    cfg->node_count = 0;
    /* Support both top-level single server (shadowsocks-rust standard) and servers[] array */
    if (json_object_object_get_ex(root, "server", &v) && json_object_is_type(v, json_type_string)) {
        if (parse_node_json(root, &cfg->nodes[0], 0, err, err_len) != 0) {
            json_object_put(root);
            return -1;
        }
        cfg->node_count = 1;
    }

    if (json_object_object_get_ex(root, "servers", &v) && json_object_is_type(v, json_type_array)) {
        size_t n = json_object_array_length(v);
        for (size_t i = 0; i < n && cfg->node_count < SS2022_MAX_NODES; i++) {
            struct json_object *item = json_object_array_get_idx(v, i);
            if (!item) continue;
            if (parse_node_json(item, &cfg->nodes[cfg->node_count], cfg->node_count, err, err_len) != 0) {
                json_object_put(root);
                return -1;
            }
            cfg->node_count++;
        }
    }

    if (cfg->node_count == 0) {
        if (err) snprintf(err, err_len, "no valid Shadowsocks 2022 server found in '%s'", path);
        json_object_put(root);
        return -1;
    }

    if (json_object_object_get_ex(root, "active_node", &v)) {
        if (json_object_is_type(v, json_type_int)) {
            int idx = json_object_get_int(v);
            if (idx >= 0 && (size_t)idx < cfg->node_count) {
                cfg->active_node = (size_t)idx;
            }
        } else if (json_object_is_type(v, json_type_string)) {
            const char *target = json_object_get_string(v);
            for (size_t i = 0; i < cfg->node_count; i++) {
                if (strcasecmp(cfg->nodes[i].name, target) == 0) {
                    cfg->active_node = i;
                    break;
                }
            }
        }
    }

    cfg->rule_count = 0;
    if (json_object_object_get_ex(root, "rules", &v) && json_object_is_type(v, json_type_array)) {
        size_t n = json_object_array_length(v);
        for (size_t i = 0; i < n && cfg->rule_count < SS2022_MAX_RULES; i++) {
            struct json_object *item = json_object_array_get_idx(v, i);
            if (item && json_object_is_type(item, json_type_string)) {
                snprintf(cfg->rules[cfg->rule_count++], sizeof(cfg->rules[0]), "%s", json_object_get_string(item));
            }
        }
    }

    json_object_put(root);
    return 0;
}

int ss_config_save_file(const ss_config_t *cfg, const char *path, char *err, size_t err_len) {
    if (!cfg || !path || cfg->node_count == 0) {
        if (err) snprintf(err, err_len, "invalid config or empty server list");
        return -1;
    }
    const ss_node_t *active = ss_config_active_node(cfg);
    struct json_object *root = json_object_new_object();

    json_object_object_add(root, "server", json_object_new_string(active->server));
    json_object_object_add(root, "server_port", json_object_new_int(active->server_port));
    json_object_object_add(root, "method", json_object_new_string(active->method));
    json_object_object_add(root, "password", json_object_new_string(active->password));
    json_object_object_add(root, "name", json_object_new_string(active->name));

    json_object_object_add(root, "local_address", json_object_new_string(cfg->local_address));
    json_object_object_add(root, "mixed_port", json_object_new_int(cfg->mixed_port));
    json_object_object_add(root, "socks_port", json_object_new_int(cfg->socks_port));
    json_object_object_add(root, "allow_lan", json_object_new_boolean(cfg->allow_lan));
    json_object_object_add(root, "enable_ipv6_inbound", json_object_new_boolean(cfg->enable_ipv6_inbound));
    json_object_object_add(root, "mode", json_object_new_string(ss_mode_to_name(cfg->mode)));
    json_object_object_add(root, "system_proxy", json_object_new_boolean(cfg->system_proxy));
    json_object_object_add(root, "tun", json_object_new_boolean(cfg->enable_tun));
    json_object_object_add(root, "dns_remote", json_object_new_string(cfg->dns_remote));
    json_object_object_add(root, "dns_direct", json_object_new_string(cfg->dns_direct));

    if (cfg->node_count > 1) {
        struct json_object *arr = json_object_new_array();
        for (size_t i = 0; i < cfg->node_count; i++) {
            if (i == cfg->active_node) continue;
            const ss_node_t *n = &cfg->nodes[i];
            struct json_object * item = json_object_new_object();
            json_object_object_add(item, "name", json_object_new_string(n->name));
            json_object_object_add(item, "server", json_object_new_string(n->server));
            json_object_object_add(item, "server_port", json_object_new_int(n->server_port));
            json_object_object_add(item, "method", json_object_new_string(n->method));
            json_object_object_add(item, "password", json_object_new_string(n->password));
            json_object_array_add(arr, item);
        }
        json_object_object_add(root, "servers", arr);
    }

    if (cfg->rule_count > 0) {
        struct json_object *rarr = json_object_new_array();
        for (size_t i = 0; i < cfg->rule_count; i++) {
            json_object_array_add(rarr, json_object_new_string(cfg->rules[i]));
        }
        json_object_object_add(root, "rules", rarr);
    }

    int rc = json_object_to_file_ext(path, root, JSON_C_TO_STRING_PRETTY | JSON_C_TO_STRING_NOSLASHESCAPE);
    if (rc != 0 && err) {
        snprintf(err, err_len, "failed to write config '%s': %s", path, json_util_get_last_err());
    }
    json_object_put(root);
    return rc;
}

int ss_config_parse_uri(const char *uri, ss_node_t *out_node, char *err, size_t err_len) {
    if (!uri || !out_node || strncmp(uri, "ss://", 5) != 0) {
        if (err) snprintf(err, err_len, "URI must start with ss://");
        return -1;
    }
    memset(out_node, 0, sizeof(*out_node));
    char body[1024];
    snprintf(body, sizeof(body), "%s", uri + 5);

    /* Extract optional #fragment (node name) */
    char *hash = strchr(body, '#');
    if (hash) {
        *hash = '\0';
        ss_percent_decode(hash + 1, out_node->name, sizeof(out_node->name));
    }

    /* Strip optional ?plugin=... query string */
    char *qmark = strchr(body, '?');
    if (qmark) {
        *qmark = '\0';
    }

    char *at = strrchr(body, '@');
    char userinfo[600];
    char hostport[400];

    if (at) {
        *at = '\0';
        if (ss_percent_decode(body, userinfo, sizeof(userinfo)) < 0) {
            if (err) snprintf(err, err_len, "invalid percent-encoding in ss:// userinfo");
            return -1;
        }
        snprintf(hostport, sizeof(hostport), "%s", at + 1);
    } else {
        /* Legacy full-base64 ss://BASE64(method:password@host:port) */
        uint8_t dec[800];
        int dlen = ss_base64_decode(body, strlen(body), dec, sizeof(dec) - 1);
        if (dlen <= 0) {
            if (err) snprintf(err, err_len, "failed to decode ss:// URI");
            return -1;
        }
        dec[dlen] = '\0';
        char *at2 = strrchr((char *)dec, '@');
        if (!at2) {
            if (err) snprintf(err, err_len, "missing '@' in decoded ss:// URI");
            return -1;
        }
        *at2 = '\0';
        snprintf(userinfo, sizeof(userinfo), "%s", (char *)dec);
        snprintf(hostport, sizeof(hostport), "%s", at2 + 1);
    }

    /* Strip trailing slash from hostport if present */
    size_t hplen = strlen(hostport);
    if (hplen > 0 && hostport[hplen - 1] == '/') {
        hostport[hplen - 1] = '\0';
    }

    /* userinfo may either be "method:password" (SIP022 plain/percent-decoded) or BASE64("method:password") (SIP002) */
    char *colon = strchr(userinfo, ':');
    if (!colon) {
        uint8_t dec_ui[600];
        int dlen = ss_base64_decode(userinfo, strlen(userinfo), dec_ui, sizeof(dec_ui) - 1);
        if (dlen <= 0) {
            if (err) snprintf(err, err_len, "invalid userinfo in ss:// URI");
            return -1;
        }
        dec_ui[dlen] = '\0';
        snprintf(userinfo, sizeof(userinfo), "%s", (char *)dec_ui);
        colon = strchr(userinfo, ':');
        if (!colon) {
            if (err) snprintf(err, err_len, "missing method:password separator in ss:// userinfo");
            return -1;
        }
    }

    *colon = '\0';
    snprintf(out_node->method, sizeof(out_node->method), "%s", userinfo);
    snprintf(out_node->password, sizeof(out_node->password), "%s", colon + 1);

    ss_addr_t parsed_addr;
    if (ss_addr_parse_hostport(&parsed_addr, hostport, 0) != 0 || parsed_addr.port == 0) {
        if (err) snprintf(err, err_len, "invalid host:port '%s' in ss:// URI", hostport);
        return -1;
    }

    if (parsed_addr.atyp == SS_ATYP_IPV4) {
        inet_ntop(AF_INET, &parsed_addr.u.ipv4, out_node->server, sizeof(out_node->server));
    } else if (parsed_addr.atyp == SS_ATYP_IPV6) {
        inet_ntop(AF_INET6, &parsed_addr.u.ipv6, out_node->server, sizeof(out_node->server));
    } else {
        snprintf(out_node->server, sizeof(out_node->server), "%s", parsed_addr.u.domain);
    }
    out_node->server_port = parsed_addr.port;

    return ss_node_validate_and_parse_keys(out_node, err, err_len);
}

int ss_config_add_or_replace_node(ss_config_t *cfg, const ss_node_t *node) {
    if (!cfg || !node) {
        return -1;
    }
    for (size_t i = 0; i < cfg->node_count; i++) {
        if (strcasecmp(cfg->nodes[i].name, node->name) == 0) {
            cfg->nodes[i] = *node;
            cfg->active_node = i;
            return 0;
        }
    }
    if (cfg->node_count >= SS2022_MAX_NODES) {
        return -1;
    }
    cfg->nodes[cfg->node_count] = *node;
    cfg->active_node = cfg->node_count;
    cfg->node_count++;
    return 0;
}

const ss_node_t *ss_config_active_node(const ss_config_t *cfg) {
    if (!cfg || cfg->node_count == 0) {
        return NULL;
    }
    size_t idx = (cfg->active_node < cfg->node_count) ? cfg->active_node : 0;
    return &cfg->nodes[idx];
}

int ss_config_ensure_state_dir(const ss_config_t *cfg) {
    if (!cfg || cfg->state_dir[0] == '\0') {
        return -1;
    }
    struct stat st;
    if (stat(cfg->state_dir, &st) == 0) {
        return S_ISDIR(st.st_mode) ? 0 : -1;
    }
    if (mkdir(cfg->state_dir, 0700) == 0 || errno == EEXIST) {
        return 0;
    }
    return -1;
}
