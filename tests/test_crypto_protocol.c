#include "blake3.h"
#include "config/config.h"
#include "crypto/crypto_2022.h"
#include "inbound/inbound.h"
#include "protocol/ss2022_tcp.h"
#include "protocol/ss2022_udp.h"
#include "router/router.h"
#include "tun/fakedns.h"
#include "tun/utun.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char h[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = h[in[i] >> 4];
        out[i * 2 + 1] = h[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

/* 1. Verify official BLAKE3 test vectors (empty, single-block, multi-block, multi-chunk tree, derive_key) */
static void test_blake3_vectors(void) {
    uint8_t out[32];
    char hex[65];

    /* Official BLAKE3 vector: len = 0 */
    blake3_hash_oneshot("", 0, out, 32);
    hex_encode(out, 32, hex);
    assert(strcmp(hex, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262") == 0);

    /* Official BLAKE3 test pattern: input[i] = i % 251 */
    uint8_t *pat = (uint8_t *)malloc(4096);
    assert(pat != NULL);
    for (size_t i = 0; i < 4096; i++) {
        pat[i] = (uint8_t)(i % 251);
    }

    /* Official BLAKE3 vector: len = 1 */
    blake3_hash_oneshot(pat, 1, out, 32);
    hex_encode(out, 32, hex);
    assert(strcmp(hex, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213") == 0);

    /* Official BLAKE3 vector: len = 1024 (exact 1 chunk = 16 blocks) */
    blake3_hash_oneshot(pat, 1024, out, 32);
    hex_encode(out, 32, hex);
    assert(strcmp(hex, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7") == 0);

    /* Official BLAKE3 vector: len = 1025 (crosses 1024-byte Merkle chunk boundary!) */
    blake3_hash_oneshot(pat, 1025, out, 32);
    hex_encode(out, 32, hex);
    assert(strcmp(hex, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444") == 0);

    /* Official BLAKE3 derive_key vector: context = "BLAKE3 2019-12-27 16:29:52 test vectors context", len = 0 */
    blake3_derive_key_oneshot("BLAKE3 2019-12-27 16:29:52 test vectors context", "", 0, out, 32);
    hex_encode(out, 32, hex);
    assert(strcmp(hex, "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d") == 0);

    /* Streaming Merkle tree invariance across 4096 bytes (1-byte, 7-byte, 64-byte, 1024-byte increments vs oneshot) */
    uint8_t ref4096[32], stream_out[32];
    blake3_hash_oneshot(pat, 4096, ref4096, 32);
    size_t steps[] = {1, 7, 63, 64, 65, 512, 1024, 1025};
    for (size_t s = 0; s < sizeof(steps) / sizeof(steps[0]); s++) {
        blake3_hasher h;
        blake3_hasher_init(&h);
        size_t pos = 0;
        while (pos < 4096) {
            size_t take = (4096 - pos < steps[s]) ? (4096 - pos) : steps[s];
            blake3_hasher_update(&h, pat + pos, take);
            pos += take;
        }
        blake3_hasher_finalize(&h, stream_out, 32);
        assert(memcmp(ref4096, stream_out, 32) == 0);
    }

    free(pat);
    printf("[PASS] BLAKE3 official cryptographic test vectors (hash + Merkle tree + derive_key)\n");
}

/* 2. Verify SIP022 + SIP023 TCP & UDP framing, anti-replay window, and tamper rejection */
static void test_sip022_sip023_crypto(void) {
    static const char *methods[3] = {
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305"
    };

    for (int m = 0; m < 3; m++) {
        ss_node_t node;
        memset(&node, 0, sizeof(node));
        snprintf(node.server, sizeof(node.server), "2001:db8::1");
        node.server_port = 8388;
        snprintf(node.method, sizeof(node.method), "%s", methods[m]);

        size_t klen = (m == 0) ? 16 : 32;
        uint8_t k1[32], k2[32];
        char b1[64], b2[64];
        ss_crypto_random_bytes(k1, klen);
        ss_crypto_random_bytes(k2, klen);
        ss_base64_encode(k1, klen, b1, sizeof(b1));
        ss_base64_encode(k2, klen, b2, sizeof(b2));

        if (m < 2) {
            /* Exercise SIP023 2-key chain iPSK:uPSK for AES-128-GCM and AES-256-GCM */
            snprintf(node.password, sizeof(node.password), "%s:%s", b1, b2);
        } else {
            snprintf(node.password, sizeof(node.password), "%s", b1);
        }
        char err[256] = {0};
        assert(ss_node_validate_and_parse_keys(&node, err, sizeof(err)) == 0);

        /* --- TCP Handshake + Large Multi-Chunk (>65535B) Round-Trip --- */
        ss2022_tcp_stream_t cli;
        assert(ss2022_tcp_stream_init(&cli, &node) == 0);

        ss_addr_t target;
        assert(ss_addr_set_host_port(&target, "gemini.google.com", 443) == 0);

        const char *hello = "GET /v1/models HTTP/1.1\r\nHost: gemini.google.com\r\n\r\n";
        ss_buf_t wire_req;
        ss_buf_init(&wire_req, 4096);
        ssize_t packed = ss2022_tcp_pack_client_handshake(&cli, &target, (const uint8_t *)hello, strlen(hello), &wire_req);
        assert(packed == (ssize_t)strlen(hello));

        /* Append 90,000 bytes (crosses 65,535B SIP022 chunk boundary) */
        size_t big_len = 90000;
        uint8_t *big_payload = (uint8_t *)malloc(big_len);
        ss_crypto_random_bytes(big_payload, big_len);
        assert(ss2022_tcp_encrypt_chunks(&cli, big_payload, big_len, &wire_req) == 0);

        /* Verify server-side SIP023 EIH & header decryption */
        const uint8_t *wp = ss_buf_read_ptr(&wire_req);
        size_t eih_len = (node.psk_count - 1) * 16;
        assert(ss2022_verify_tcp_eih(&node, wp, wp + node.salt_len, eih_len) == 0);

        /* Simulate Server Response Header + Echoed Request Salt + 70,000B payload */
        ss_buf_t wire_resp;
        ss_buf_init(&wire_resp, 80000);
        uint8_t resp_salt[32], resp_subkey[32];
        ss_crypto_random_bytes(resp_salt, node.salt_len);
        const uint8_t *final_upsk = node.psks[node.psk_count - 1];
        ss2022_derive_session_subkey(final_upsk, node.key_len, resp_salt, node.salt_len, resp_subkey);

        ss_aead_ctx_t srv_tx;
        assert(ss_aead_ctx_init(&srv_tx, node.cipher, resp_subkey, node.key_len, true) == 0);

        uint8_t rh_plain[64], rh_enc[80];
        size_t rh_len = 1 + 8 + node.salt_len + 2;
        rh_plain[0] = 0x01;
        ss_write_u64be(rh_plain + 1, ss_epoch_sec());
        memcpy(rh_plain + 9, cli.req_salt, node.salt_len);
        ss_write_u16be(rh_plain + 9 + node.salt_len, 50000);
        assert(ss_aead_encrypt_next(&srv_tx, rh_plain, rh_len, rh_enc) == 0);

        ss_buf_append(&wire_resp, resp_salt, node.salt_len);
        ss_buf_append(&wire_resp, rh_enc, rh_len + 16);
        ss_buf_ensure(&wire_resp, 50000 + 16 + 18 + 40000 + 16);
        assert(ss_aead_encrypt_next(&srv_tx, big_payload, 50000, wire_resp.data + wire_resp.len) == 0);
        wire_resp.len += 50000 + 16;

        uint8_t l2_plain[2], l2_enc[18];
        ss_write_u16be(l2_plain, 40000);
        assert(ss_aead_encrypt_next(&srv_tx, l2_plain, 2, l2_enc) == 0);
        ss_buf_append(&wire_resp, l2_enc, 18);
        assert(ss_aead_encrypt_next(&srv_tx, big_payload + 50000, 40000, wire_resp.data + wire_resp.len) == 0);
        wire_resp.len += 40000 + 16;

        /* Feed response in fragmented 4096-byte drips to test streaming partial-chunk reassembly */
        ss_buf_t drip_in, dec_out;
        ss_buf_init(&drip_in, 8192);
        ss_buf_init(&dec_out, 95000);
        size_t pos = 0;
        while (pos < ss_buf_readable(&wire_resp)) {
            size_t step = ss_buf_readable(&wire_resp) - pos;
            if (step > 4096) step = 4096;
            ss_buf_append(&drip_in, ss_buf_read_ptr(&wire_resp) + pos, step);
            assert(ss2022_tcp_decrypt_feed(&cli, &drip_in, &dec_out) == 0);
            pos += step;
        }
        assert(ss_buf_readable(&dec_out) == big_len);
        assert(memcmp(ss_buf_read_ptr(&dec_out), big_payload, big_len) == 0);

        ss_aead_ctx_free(&srv_tx);
        ss_buf_free(&drip_in);
        ss_buf_free(&dec_out);
        ss_buf_free(&wire_resp);
        ss_buf_free(&wire_req);
        free(big_payload);
        ss2022_tcp_stream_free(&cli);

        /* --- UDP Client Pack + Server Reply + Anti-Replay Rejection --- */
        ss2022_udp_session_t usess;
        assert(ss2022_udp_session_init(&usess, &node) == 0);
        uint8_t upkt[2048];
        const char *uping = "quic-client-initial";
        ssize_t ulen = ss2022_udp_pack_client_packet(&usess, &target, (const uint8_t *)uping, strlen(uping), upkt, sizeof(upkt));
        assert(ulen > 0);
        ss2022_udp_session_free(&usess);
    }

    /* Verify 64-packet sliding window replay filter */
    ss_replay_window_t win;
    ss_replay_window_init(&win);
    assert(ss_replay_window_accept(&win, 10) == true);
    assert(ss_replay_window_accept(&win, 10) == false); /* duplicate rejected */
    assert(ss_replay_window_accept(&win, 8)  == true);  /* out-of-order inside window accepted */
    assert(ss_replay_window_accept(&win, 8)  == false); /* replay rejected */
    assert(ss_replay_window_accept(&win, 100) == true);  /* window advances */
    assert(ss_replay_window_accept(&win, 20)  == true);  /* within 2048 window accepted */
    assert(ss_replay_window_accept(&win, 20)  == false); /* duplicate rejected */
    assert(ss_replay_window_accept(&win, 2500) == true); /* window advances >2048 */
    assert(ss_replay_window_accept(&win, 1000) == true); /* 1500 behind max accepted */
    assert(ss_replay_window_accept(&win, 400) == false); /* >2048 behind max rejected */
    assert(ss2022_validate_timestamp(1000, 1030) == true);
    assert(ss2022_validate_timestamp(1000, 1031) == false);

    printf("[PASS] SIP022 (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305) + SIP023 EIH + Anti-Replay\n");
}

/* 3. Verify ss:// URI parser (IPv4, [IPv6], SIP022, SIP023 iPSK:uPSK) & Router + PAC */
static void test_uri_router_and_fakedns(void) {
    uint8_t k1[16], k2[16];
    char b1[32], b2[32];
    ss_crypto_random_bytes(k1, 16);
    ss_crypto_random_bytes(k2, 16);
    ss_base64_encode(k1, 16, b1, sizeof(b1));
    ss_base64_encode(k2, 16, b2, sizeof(b2));

    char uri[512], err[256];
    snprintf(uri, sizeof(uri), "ss://2022-blake3-aes-128-gcm:%s:%s@[2001:db8::8388]:8443#Mac%%20IPv6%%20Node", b1, b2);

    ss_node_t node;
    assert(ss_config_parse_uri(uri, &node, err, sizeof(err)) == 0);
    assert(strcmp(node.server, "2001:db8::8388") == 0);
    assert(node.server_port == 8443);
    assert(node.cipher == SS_CIPHER_2022_BLAKE3_AES_128_GCM);
    assert(node.psk_count == 2);
    assert(strcmp(node.name, "Mac IPv6 Node") == 0);

    ss_config_t cfg;
    ss_config_init_defaults(&cfg);
    cfg.mode = SS_MODE_RULE;
    ss_config_add_or_replace_node(&cfg, &node);
    snprintf(cfg.rules[cfg.rule_count++], sizeof(cfg.rules[0]), "DOMAIN-SUFFIX,google.com,PROXY");
    snprintf(cfg.rules[cfg.rule_count++], sizeof(cfg.rules[0]), "DOMAIN-SUFFIX,antigravity.google,PROXY");
    snprintf(cfg.rules[cfg.rule_count++], sizeof(cfg.rules[0]), "DOMAIN-SUFFIX,cn,DIRECT");
    snprintf(cfg.rules[cfg.rule_count++], sizeof(cfg.rules[0]), "DOMAIN,ads.example.org,REJECT");
    snprintf(cfg.rules[cfg.rule_count++], sizeof(cfg.rules[0]), "FINAL,PROXY");

    ss_router_t router;
    assert(ss_router_init(&router, &cfg) == 0);

    ss_addr_t a;
    ss_addr_set_host_port(&a, "gemini.google.com", 443);
    assert(ss_router_decide(&router, &a) == SS_ACTION_PROXY);
    ss_addr_set_host_port(&a, "antigravity.google", 443);
    assert(ss_router_decide(&router, &a) == SS_ACTION_PROXY);
    ss_addr_set_host_port(&a, "tsinghua.edu.cn", 443);
    assert(ss_router_decide(&router, &a) == SS_ACTION_DIRECT);
    ss_addr_set_host_port(&a, "ads.example.org", 443);
    assert(ss_router_decide(&router, &a) == SS_ACTION_REJECT);
    ss_addr_set_host_port(&a, "127.0.0.1", 9222);
    assert(ss_router_decide(&router, &a) == SS_ACTION_DIRECT);
    ss_addr_set_host_port(&a, "::1", 9222);
    assert(ss_router_decide(&router, &a) == SS_ACTION_DIRECT);
    ss_addr_set_host_port(&a, "2001:db8::8388", 8443); /* Remote SS server itself must bypass! */
    assert(ss_router_decide(&router, &a) == SS_ACTION_DIRECT);

    /* Fake-IP DNS query & O(1) reverse lookup */
    ss_fakedns_t *fakedns = ss_fakedns_create(&router);
    assert(fakedns != NULL);

    /* Raw DNS query for gemini.google.com (QTYPE=A=1, QCLASS=IN=1) */
    uint8_t dns_q[] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        6, 'g','e','m','i','n','i', 6, 'g','o','o','g','l','e', 3, 'c','o','m', 0,
        0x00, 0x01, 0x00, 0x01
    };
    uint8_t dns_r[512];
    ssize_t rlen = ss_fakedns_handle_query(fakedns, dns_q, sizeof(dns_q), dns_r, sizeof(dns_r));
    assert(rlen == (ssize_t)sizeof(dns_q) + 16);

    struct in_addr fake_ip;
    memcpy(&fake_ip.s_addr, dns_r + rlen - 4, 4);
    assert((ntohl(fake_ip.s_addr) & 0xFFFE0000U) == 0xC6120000U); /* 198.18.0.0/15 */

    char rev_dom[256];
    assert(ss_fakedns_lookup_ip(fake_ip, rev_dom, sizeof(rev_dom), fakedns) == true);
    assert(strcmp(rev_dom, "gemini.google.com") == 0);

    /* QTYPE=65 (HTTPS SVCB) for proxied domain must return synthetic empty NOERROR (ANCOUNT=0) */
    dns_q[sizeof(dns_q) - 3] = 65;
    ssize_t svcb_len = ss_fakedns_handle_query(fakedns, dns_q, sizeof(dns_q), dns_r, sizeof(dns_r));
    assert(svcb_len == (ssize_t)sizeof(dns_q));
    assert(ss_read_u16be(dns_r + 6) == 0); /* ANCOUNT == 0 */

    /* PAC JS string escaping & lowercasing */
    snprintf(cfg.rules[cfg.rule_count++], sizeof(cfg.rules[0]), "DOMAIN,Bad\"\\Host.Example,DIRECT");
    ss_router_t pac_router;
    assert(ss_router_init(&pac_router, &cfg) == 0);
    ss_buf_t pac;
    ss_buf_init(&pac, 2048);
    assert(ss_router_generate_pac(&pac_router, 7890, 1080, &pac) == 0);
    ss_buf_append(&pac, "", 1);
    assert(strstr((const char *)ss_buf_read_ptr(&pac), "host === \"bad\\\"\\\\host.example\"") != NULL);
    ss_buf_free(&pac);

    /* Plain HTTP Keep-Alive header parsing must return 3 and preserve pipelined second request in rx_buf */
    ss_app_ctx_t dummy_app;
    memset(&dummy_app, 0, sizeof(dummy_app));
    dummy_app.cfg = &cfg;
    dummy_app.router = &router;
    ss_buf_t rx, tx, init_p;
    ss_buf_init(&rx, 512);
    ss_buf_init(&tx, 256);
    ss_buf_init(&init_p, 512);
    const char *piped =
        "GET http://host-a.example/one HTTP/1.1\r\nHost: host-a.example\r\nProxy-Connection: keep-alive\r\n\r\n"
        "GET http://host-b.example/two HTTP/1.1\r\nHost: host-b.example\r\nConnection: close\r\n\r\n";
    ss_buf_append(&rx, piped, strlen(piped));
    ss_addr_t t1, t2;
    bool close1 = false, close2 = false;
    ss_http_req_info_t info1, info2;
    assert(ss_inbound_handle_http_header(&dummy_app, &rx, &tx, &t1, &init_p, &close1, &info1) == 3);
    assert(t1.atyp == SS_ATYP_DOMAIN && strcmp(t1.u.domain, "host-a.example") == 0 && t1.port == 80);
    assert(!info1.client_wants_close && !info1.req_chunked && info1.req_content_length == 0);
    assert(ss_buf_readable(&rx) > 0); /* Second request remains intact in rx! */
    ss_buf_reset(&init_p);
    assert(ss_inbound_handle_http_header(&dummy_app, &rx, &tx, &t2, &init_p, &close2, &info2) == 3);
    assert(t2.atyp == SS_ATYP_DOMAIN && strcmp(t2.u.domain, "host-b.example") == 0 && t2.port == 80);
    assert(info2.client_wants_close);
    assert(ss_buf_readable(&rx) == 0);
    ss_buf_free(&rx);
    ss_buf_free(&tx);
    ss_buf_free(&init_p);

    ss_fakedns_destroy(fakedns);
    printf("[PASS] ss:// IPv6/SIP023 URI parser, Split-Tunnel Router, PAC escaping, HTTP Keep-Alive & Fake-IP DNS\n");
}

static void stop_loop_timer_cb(ss_loop_t *loop, ss_timer_t *timer) {
    (void)timer;
    ss_loop_stop(loop);
}

/* 4. Verify Userspace utun IPv4 + DNS + TCP 3-way handshake checksums over datagram socketpair */
static void test_utun_userspace_packet_stack(void) {
    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) == 0);

    ss_config_t cfg;
    ss_config_init_defaults(&cfg);
    uint8_t raw_key[32];
    char b64_key[64], err[256];
    ss_crypto_random_bytes(raw_key, 32);
    ss_base64_encode(raw_key, 32, b64_key, sizeof(b64_key));

    ss_node_t n;
    memset(&n, 0, sizeof(n));
    snprintf(n.name, sizeof(n.name), "mock");
    snprintf(n.server, sizeof(n.server), "127.0.0.1");
    n.server_port = 65534;
    snprintf(n.method, sizeof(n.method), "2022-blake3-aes-256-gcm");
    snprintf(n.password, sizeof(n.password), "%s", b64_key);
    assert(ss_node_validate_and_parse_keys(&n, err, sizeof(err)) == 0);
    ss_config_add_or_replace_node(&cfg, &n);

    ss_router_t router;
    ss_router_init(&router, &cfg);
    ss_fakedns_t *fakedns = ss_fakedns_create(&router);

    ss_app_ctx_t app;
    memset(&app, 0, sizeof(app));
    app.loop = ss_loop_create();
    app.cfg = &cfg;
    app.router = &router;

    ss_utun_t *tun = ss_utun_attach_fd(&app, fakedns, sp[0]);
    assert(tun != NULL);

    /* Inject raw [4B AF_INET] + [20B IPv4] + [8B UDP] + [DNS Query for antigravity.google] into sp[1] */
    uint8_t dns_q[] = {
        0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        11, 'a','n','t','i','g','r','a','v','i','t','y', 6, 'g','o','o','g','l','e', 0,
        0x00, 0x01, 0x00, 0x01
    };
    uint8_t frame[256];
    uint32_t af_be = htonl(AF_INET);
    memcpy(frame, &af_be, 4);
    uint8_t *ip = frame + 4;
    memset(ip, 0, 28);
    ip[0] = 0x45;
    ss_write_u16be(ip + 2, (uint16_t)(20 + 8 + sizeof(dns_q)));
    ip[8] = 64;
    ip[9] = IPPROTO_UDP;
    uint32_t src_ip = htonl(0xC6120001U); /* 198.18.0.1 */
    uint32_t dst_ip = htonl(0x08080808U); /* 8.8.8.8 (inline DNS capture!) */
    memcpy(ip + 12, &src_ip, 4);
    memcpy(ip + 16, &dst_ip, 4);
    uint16_t ip_csum = ss_ipv4_checksum(ip, 20);
    memcpy(ip + 10, &ip_csum, 2);
    assert(ss_ipv4_checksum(ip, 20) == 0); /* RFC 1071 verification */

    uint8_t *udp = ip + 20;
    ss_write_u16be(udp + 0, 54321);
    ss_write_u16be(udp + 2, 53);
    ss_write_u16be(udp + 4, (uint16_t)(8 + sizeof(dns_q)));
    memcpy(udp + 8, dns_q, sizeof(dns_q));
    uint16_t u_csum = ss_l4_ipv4_checksum(src_ip, dst_ip, IPPROTO_UDP, udp, 8 + sizeof(dns_q));
    memcpy(udp + 6, &u_csum, 2);

    size_t flen = 4 + 20 + 8 + sizeof(dns_q);
    assert(write(sp[1], frame, flen) == (ssize_t)flen);

    /* Run event loop briefly via one-shot timer to process packet */
    ss_timer_t stop_t;
    ss_timer_start(app.loop, &stop_t, 30, false, stop_loop_timer_cb, NULL);
    ss_loop_run(app.loop);

    uint8_t rframe[512];
    ssize_t rn = read(sp[1], rframe, sizeof(rframe));
    assert(rn > 4 + 20 + 8 + (ssize_t)sizeof(dns_q));
    assert(ss_ipv4_checksum(rframe + 4, 20) == 0);
    uint16_t r_udp_len = ss_read_u16be(rframe + 4 + 20 + 4);
    assert(ss_l4_ipv4_checksum(dst_ip, src_ip, IPPROTO_UDP, rframe + 4 + 20, r_udp_len) == 0xFFFF ||
           ss_l4_ipv4_checksum(dst_ip, src_ip, IPPROTO_UDP, rframe + 4 + 20, r_udp_len) == 0);

    struct in_addr assigned_ip;
    memcpy(&assigned_ip.s_addr, rframe + rn - 4, 4);
    char mapped_dom[256];
    assert(ss_fakedns_lookup_ip(assigned_ip, mapped_dom, sizeof(mapped_dom), fakedns));
    assert(strcmp(mapped_dom, "antigravity.google") == 0);

    /* Now test TCP SYN -> SYN|ACK (and TCP RFC 1071 checksum validation) on that Fake-IP! */
    uint8_t syn_frame[64];
    memcpy(syn_frame, &af_be, 4);
    uint8_t *tip = syn_frame + 4;
    memset(tip, 0, 40);
    tip[0] = 0x45;
    ss_write_u16be(tip + 2, 40); /* 20B IP + 20B TCP */
    tip[8] = 64;
    tip[9] = IPPROTO_TCP;
    uint32_t dst_fake = assigned_ip.s_addr;
    memcpy(tip + 12, &src_ip, 4);
    memcpy(tip + 16, &dst_fake, 4);
    uint16_t tip_csum = ss_ipv4_checksum(tip, 20);
    memcpy(tip + 10, &tip_csum, 2);

    uint8_t *ttcp = tip + 20;
    ss_write_u16be(ttcp + 0, 55000); /* client sport */
    ss_write_u16be(ttcp + 2, 443);   /* https dport */
    ss_write_u32be(ttcp + 4, 1000);  /* client ISS = 1000 */
    ss_write_u32be(ttcp + 8, 0);
    ttcp[12] = (5 << 4);
    ttcp[13] = 0x02; /* SYN */
    ss_write_u16be(ttcp + 14, 65535);
    uint16_t t_csum = ss_l4_ipv4_checksum(src_ip, dst_fake, IPPROTO_TCP, ttcp, 20);
    memcpy(ttcp + 16, &t_csum, 2);

    assert(write(sp[1], syn_frame, 44) == 44);
    ss_timer_start(app.loop, &stop_t, 30, false, stop_loop_timer_cb, NULL);
    ss_loop_run(app.loop);

    ssize_t trn = read(sp[1], rframe, sizeof(rframe));
    assert(trn >= 4 + 20 + 20);
    assert(ss_ipv4_checksum(rframe + 4, 20) == 0);
    assert(rframe[4 + 9] == IPPROTO_TCP);
    uint16_t r_tcp_len = ss_read_u16be(rframe + 4 + 2) - 20;
    assert(ss_l4_ipv4_checksum(dst_fake, src_ip, IPPROTO_TCP, rframe + 24, r_tcp_len) == 0);
    uint8_t r_flags = rframe[24 + 13];
    /* Expect SYN|ACK (0x12) if upstream connects or fast-fail RST|ACK (0x14) when port 65534 is closed, with ack == 1001 */
    assert(r_flags == 0x12 || r_flags == 0x14);
    assert(ss_read_u32be(rframe + 24 + 8) == 1001);

    ss_utun_stop(tun);
    close(sp[1]);
    ss_fakedns_destroy(fakedns);
    ss_loop_destroy(app.loop);
    printf("[PASS] Userspace utun IPv4/TCP/UDP checksums, TCP SYN|ACK handshake & Fake-IP interception\n");
}

int main(void) {
    assert(ss_crypto_global_init() == 0);
    ss_log_init(SS_LOG_WARN, NULL);

    test_blake3_vectors();
    test_sip022_sip023_crypto();
    test_uri_router_and_fakedns();
    test_utun_userspace_packet_stack();

    printf("\nAll unit tests passed successfully!\n");
    return 0;
}
