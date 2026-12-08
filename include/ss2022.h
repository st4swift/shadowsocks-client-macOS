#ifndef SS2022_COMMON_H
#define SS2022_COMMON_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>

#define SS2022_VERSION "1.0.0"
#define SS2022_MAX_DOMAIN_LEN 255
#define SS2022_MAX_PSK_CHAIN 8
#define SS2022_MAX_PADDING 900
#define SS2022_MAX_CHUNK_LEN 65535
#define SS2022_TIMESTAMP_TOLERANCE 30

/* SOCKS5 / Shadowsocks ATYP values */
typedef enum {
    SS_ATYP_IPV4   = 0x01,
    SS_ATYP_DOMAIN = 0x03,
    SS_ATYP_IPV6   = 0x04,
} ss_atyp_t;

typedef struct {
    ss_atyp_t atyp;
    union {
        struct in_addr ipv4;
        struct in6_addr ipv6;
        char domain[SS2022_MAX_DOMAIN_LEN + 1];
    } u;
    uint16_t port; /* host byte order */
} ss_addr_t;

/* Dynamic linear byte buffer */
typedef struct {
    uint8_t *data;
    size_t len;
    size_t off;
    size_t cap;
} ss_buf_t;

/* Logging levels */
typedef enum {
    SS_LOG_DEBUG = 0,
    SS_LOG_INFO  = 1,
    SS_LOG_WARN  = 2,
    SS_LOG_ERROR = 3,
} ss_log_level_t;

void ss_log_init(ss_log_level_t level, const char *log_file_path);
void ss_log_close(void);
void ss_log_set_level(ss_log_level_t level);
void ss_log_write(ss_log_level_t level, const char *file, int line, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

#define LOG_DEBUG(...) ss_log_write(SS_LOG_DEBUG, __FILE__, __LINE__, __VA_ARGS__)
#define LOG_INFO(...)  ss_log_write(SS_LOG_INFO,  __FILE__, __LINE__, __VA_ARGS__)
#define LOG_WARN(...)  ss_log_write(SS_LOG_WARN,  __FILE__, __LINE__, __VA_ARGS__)
#define LOG_ERROR(...) ss_log_write(SS_LOG_ERROR, __FILE__, __LINE__, __VA_ARGS__)

/* Buffer API */
int  ss_buf_init(ss_buf_t *b, size_t initial_cap);
void ss_buf_free(ss_buf_t *b);
void ss_buf_reset(ss_buf_t *b);
size_t ss_buf_readable(const ss_buf_t *b);
uint8_t *ss_buf_read_ptr(const ss_buf_t *b);
int  ss_buf_ensure(ss_buf_t *b, size_t extra);
int  ss_buf_append(ss_buf_t *b, const void *src, size_t n);
void ss_buf_consume(ss_buf_t *b, size_t n);
void ss_buf_compact(ss_buf_t *b);

/* Address & encoding helpers */
int  ss_addr_from_sockaddr(ss_addr_t *out, const struct sockaddr *sa);
int  ss_addr_to_sockaddr(const ss_addr_t *addr, struct sockaddr_storage *ss, socklen_t *ss_len);
int  ss_addr_parse_hostport(ss_addr_t *out, const char *hostport, uint16_t default_port);
int  ss_addr_set_host_port(ss_addr_t *out, const char *host, uint16_t port);
void ss_addr_format(const ss_addr_t *addr, char *buf, size_t buf_len);
int  ss_addr_encode_socks(const ss_addr_t *addr, uint8_t *out, size_t out_cap);
int  ss_addr_decode_socks(ss_addr_t *out, const uint8_t *in, size_t in_len);
bool ss_addr_equal(const ss_addr_t *a, const ss_addr_t *b);

/* Base64 (standard & URL-safe) and percent-decode */
int  ss_base64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap);
int  ss_base64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap);
int  ss_percent_decode(const char *in, char *out, size_t out_cap);

/* Socket & time helpers */
int  ss_set_nonblocking(int fd);
int  ss_set_cloexec(int fd);
int  ss_set_tcp_nodelay(int fd);
int  ss_set_nosigpipe(int fd);
uint64_t ss_now_ms(void);
uint64_t ss_epoch_sec(void);

/* Endian helpers */
static inline uint16_t ss_read_u16be(const uint8_t *p) {
    return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static inline void ss_write_u16be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFF);
}

static inline uint32_t ss_read_u32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void ss_write_u32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFF);
}

static inline uint64_t ss_read_u64be(const uint8_t *p) {
    return ((uint64_t)ss_read_u32be(p) << 32) | (uint64_t)ss_read_u32be(p + 4);
}

static inline void ss_write_u64be(uint8_t *p, uint64_t v) {
    ss_write_u32be(p, (uint32_t)(v >> 32));
    ss_write_u32be(p + 4, (uint32_t)(v & 0xFFFFFFFFULL));
}

#endif /* SS2022_COMMON_H */
