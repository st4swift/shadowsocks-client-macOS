#include "inbound/inbound.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static bool header_val_contains_token_ci(const char *val, size_t val_len, const char *token) {
    size_t tlen = strlen(token);
    if (tlen == 0 || val_len < tlen) return false;
    for (size_t i = 0; i + tlen <= val_len; i++) {
        if (strncasecmp(val + i, token, tlen) == 0) {
            bool left_ok = (i == 0) || val[i - 1] == ' ' || val[i - 1] == '\t' || val[i - 1] == ',' || val[i - 1] == ';';
            bool right_ok = (i + tlen == val_len) || val[i + tlen] == ' ' || val[i + tlen] == '\t' ||
                            val[i + tlen] == ',' || val[i + tlen] == ';';
            if (left_ok && right_ok) return true;
        }
    }
    return false;
}

/* Returns:
   0  -> need more bytes in rx_buf
   1  -> local HTTP response queued into tx_buf (e.g. /proxy.pac or /health), close after flushing tx_buf
   2  -> CONNECT tunnel target parsed into out_target; caller enters opaque streaming
   3  -> plain HTTP proxy request parsed into out_target + out_initial_payload (headers only) + out_req_info
  -1  -> malformed HTTP request (error response queued if possible) */
int ss_inbound_handle_http_header(ss_app_ctx_t *app,
                                  ss_buf_t *rx_buf,
                                  ss_buf_t *tx_buf,
                                  ss_addr_t *out_target,
                                  ss_buf_t *out_initial_payload,
                                  bool *out_close_after_tx,
                                  ss_http_req_info_t *out_req_info) {
    size_t avail = ss_buf_readable(rx_buf);
    const uint8_t *ptr = ss_buf_read_ptr(rx_buf);

    const uint8_t *hdr_end = NULL;
    for (size_t i = 0; i + 3 < avail; i++) {
        if (ptr[i] == '\r' && ptr[i + 1] == '\n' && ptr[i + 2] == '\r' && ptr[i + 3] == '\n') {
            hdr_end = ptr + i + 4;
            break;
        }
    }
    if (!hdr_end) {
        if (avail > 16384) {
            return -1;
        }
        return 0;
    }

    size_t hdr_len = (size_t)(hdr_end - ptr);
    char *hdr_copy = (char *)malloc(hdr_len + 1);
    if (!hdr_copy) {
        return -1;
    }
    memcpy(hdr_copy, ptr, hdr_len);
    hdr_copy[hdr_len] = '\0';

    char *line_end = strstr(hdr_copy, "\r\n");
    if (!line_end) {
        free(hdr_copy);
        return -1;
    }
    *line_end = '\0';

    char method[32] = {0};
    char uri[2048] = {0};
    char version[32] = {0};
    if (sscanf(hdr_copy, "%31s %2047s %31s", method, uri, version) != 3) {
        free(hdr_copy);
        return -1;
    }

    /* 1) HTTPS / WebSocket / gRPC CONNECT tunnel */
    if (strcasecmp(method, "CONNECT") == 0) {
        if (ss_addr_parse_hostport(out_target, uri, 443) != 0 || out_target->port == 0) {
            const char *bad = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
            ss_buf_append(tx_buf, bad, strlen(bad));
            *out_close_after_tx = true;
            free(hdr_copy);
            ss_buf_consume(rx_buf, hdr_len);
            return 1;
        }
        ss_buf_consume(rx_buf, hdr_len);
        if (ss_buf_readable(rx_buf) > 0) {
            ss_buf_append(out_initial_payload, ss_buf_read_ptr(rx_buf), ss_buf_readable(rx_buf));
            ss_buf_reset(rx_buf);
        }
        const char *ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
        ss_buf_append(tx_buf, ok, strlen(ok));
        free(hdr_copy);
        return 2;
    }

    /* 2) Local PAC & Health endpoints */
    if (uri[0] == '/') {
        if (strncmp(uri, "/proxy.pac", 10) == 0 || strncmp(uri, "/pac", 4) == 0 || strncmp(uri, "/wpad.dat", 9) == 0) {
            ss_buf_t pac;
            ss_buf_init(&pac, 2048);
            ss_router_generate_pac(app->router, app->cfg->mixed_port, app->cfg->socks_port, &pac);
            char resp_hdr[256];
            snprintf(resp_hdr, sizeof(resp_hdr),
                     "HTTP/1.1 200 OK\r\n"
                     "Content-Type: application/x-ns-proxy-autoconfig\r\n"
                     "Content-Length: %zu\r\n"
                     "Cache-Control: no-cache, no-store\r\n"
                     "Connection: close\r\n\r\n",
                     ss_buf_readable(&pac));
            ss_buf_append(tx_buf, resp_hdr, strlen(resp_hdr));
            if (strcasecmp(method, "HEAD") != 0) {
                ss_buf_append(tx_buf, ss_buf_read_ptr(&pac), ss_buf_readable(&pac));
            }
            ss_buf_free(&pac);
            ss_buf_consume(rx_buf, hdr_len);
            *out_close_after_tx = true;
            free(hdr_copy);
            return 1;
        }
        if (strncmp(uri, "/health", 7) == 0) {
            const char *resp = "HTTP/1.1 200 OK\r\n"
                               "Content-Type: application/json\r\n"
                               "Content-Length: 15\r\n"
                               "Connection: close\r\n\r\n"
                               "{\"status\":\"ok\"}";
            ss_buf_append(tx_buf, resp, strlen(resp));
            ss_buf_consume(rx_buf, hdr_len);
            *out_close_after_tx = true;
            free(hdr_copy);
            return 1;
        }
    }

    /* 3) Plain HTTP Proxy Request: METHOD http://host[:port]/path HTTP/1.x */
    char hostport[512] = {0};
    const char *rel_path = "/";
    if (strncasecmp(uri, "http://", 7) == 0) {
        const char *authority = uri + 7;
        const char *slash = strchr(authority, '/');
        if (slash) {
            size_t alen = (size_t)(slash - authority);
            if (alen == 0 || alen >= sizeof(hostport)) {
                free(hdr_copy);
                return -1;
            }
            memcpy(hostport, authority, alen);
            hostport[alen] = '\0';
            rel_path = slash;
        } else {
            snprintf(hostport, sizeof(hostport), "%s", authority);
            rel_path = "/";
        }
    } else {
        /* Fallback to Host: header */
        rel_path = uri;
        char *scan = line_end + 2;
        while (scan && *scan && !(scan[0] == '\r' && scan[1] == '\n')) {
            char *next = strstr(scan, "\r\n");
            if (!next) break;
            if (strncasecmp(scan, "Host:", 5) == 0) {
                const char *hv = scan + 5;
                while (*hv == ' ' || *hv == '\t') hv++;
                size_t hlen = (size_t)(next - hv);
                if (hlen < sizeof(hostport)) {
                    memcpy(hostport, hv, hlen);
                    hostport[hlen] = '\0';
                }
                break;
            }
            scan = next + 2;
        }
    }

    if (hostport[0] == '\0' || ss_addr_parse_hostport(out_target, hostport, 80) != 0) {
        const char *bad = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
        ss_buf_append(tx_buf, bad, strlen(bad));
        *out_close_after_tx = true;
        ss_buf_consume(rx_buf, hdr_len);
        free(hdr_copy);
        return 1;
    }

    ss_http_req_info_t rinfo;
    memset(&rinfo, 0, sizeof(rinfo));
    rinfo.is_head = (strcasecmp(method, "HEAD") == 0);
    rinfo.client_wants_close = (strcasecmp(version, "HTTP/1.0") == 0);

    /* Rebuild origin-form HTTP request stripping Proxy-* headers and parsing framing headers */
    char req_line[2300];
    int rlen = snprintf(req_line, sizeof(req_line), "%s %s %s\r\n", method, rel_path, version);
    if (rlen <= 0 || (size_t)rlen >= sizeof(req_line)) {
        free(hdr_copy);
        return -1;
    }
    ss_buf_append(out_initial_payload, req_line, (size_t)rlen);

    char *scan = line_end + 2;
    while (scan && *scan) {
        char *next = strstr(scan, "\r\n");
        if (!next) break;
        size_t l = (size_t)(next - scan);
        if (l == 0) {
            break; /* Final blank line */
        }
        if (strncasecmp(scan, "Proxy-Connection:", 17) == 0) {
            const char *v = scan + 17;
            size_t vl = l - 17;
            if (header_val_contains_token_ci(v, vl, "close")) {
                rinfo.client_wants_close = true;
            } else if (header_val_contains_token_ci(v, vl, "keep-alive")) {
                rinfo.client_wants_close = false;
            }
            scan = next + 2;
            continue;
        }
        if (strncasecmp(scan, "Proxy-Authorization:", 20) == 0) {
            scan = next + 2;
            continue;
        }
        if (strncasecmp(scan, "Connection:", 11) == 0) {
            const char *v = scan + 11;
            size_t vl = l - 11;
            if (header_val_contains_token_ci(v, vl, "close")) {
                rinfo.client_wants_close = true;
            } else if (header_val_contains_token_ci(v, vl, "keep-alive")) {
                rinfo.client_wants_close = false;
            }
        } else if (strncasecmp(scan, "Content-Length:", 15) == 0) {
            const char *v = scan + 15;
            while (v < next && (*v == ' ' || *v == '\t')) v++;
            char *endp = NULL;
            long long cl = strtoll(v, &endp, 10);
            if (endp == v || cl < 0) {
                const char *bad = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
                ss_buf_append(tx_buf, bad, strlen(bad));
                *out_close_after_tx = true;
                ss_buf_consume(rx_buf, hdr_len);
                free(hdr_copy);
                return 1;
            }
            rinfo.req_content_length = (int64_t)cl;
        } else if (strncasecmp(scan, "Transfer-Encoding:", 18) == 0) {
            if (header_val_contains_token_ci(scan + 18, l - 18, "chunked")) {
                rinfo.req_chunked = true;
            }
        }
        ss_buf_append(out_initial_payload, scan, l);
        ss_buf_append(out_initial_payload, "\r\n", 2);
        scan = next + 2;
    }
    ss_buf_append(out_initial_payload, "\r\n", 2);

    /* Consume only the header block; request body or pipelined next request remains in rx_buf */
    ss_buf_consume(rx_buf, hdr_len);
    if (out_req_info) {
        *out_req_info = rinfo;
    }
    free(hdr_copy);
    return 3;
}
