#include "ss2022.h"

#include <fcntl.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

int ss_buf_init(ss_buf_t *b, size_t initial_cap) {
    memset(b, 0, sizeof(*b));
    if (initial_cap == 0) {
        return 0;
    }
    b->data = (uint8_t *)malloc(initial_cap);
    if (!b->data) {
        return -1;
    }
    b->cap = initial_cap;
    return 0;
}

void ss_buf_free(ss_buf_t *b) {
    if (b && b->data) {
        free(b->data);
    }
    if (b) {
        memset(b, 0, sizeof(*b));
    }
}

void ss_buf_reset(ss_buf_t *b) {
    if (!b) {
        return;
    }
    b->len = 0;
    b->off = 0;
}

size_t ss_buf_readable(const ss_buf_t *b) {
    return (b && b->len >= b->off) ? (b->len - b->off) : 0;
}

uint8_t *ss_buf_read_ptr(const ss_buf_t *b) {
    return (b && b->data) ? (b->data + b->off) : NULL;
}

void ss_buf_compact(ss_buf_t *b) {
    if (!b || b->off == 0) {
        return;
    }
    size_t rem = ss_buf_readable(b);
    if (rem > 0) {
        memmove(b->data, b->data + b->off, rem);
    }
    b->off = 0;
    b->len = rem;
}

int ss_buf_ensure(ss_buf_t *b, size_t extra) {
    if (!b) {
        return -1;
    }
    if (b->cap - b->len >= extra) {
        return 0;
    }
    if (b->off > 0 && (b->cap - ss_buf_readable(b) >= extra)) {
        ss_buf_compact(b);
        return 0;
    }
    ss_buf_compact(b);
    size_t needed = b->len + extra;
    size_t new_cap = b->cap ? b->cap : 4096;
    while (new_cap < needed) {
        if (new_cap > (SIZE_MAX / 2)) {
            return -1;
        }
        new_cap *= 2;
    }
    uint8_t *p = (uint8_t *)realloc(b->data, new_cap);
    if (!p) {
        return -1;
    }
    b->data = p;
    b->cap = new_cap;
    return 0;
}

int ss_buf_append(ss_buf_t *b, const void *src, size_t n) {
    if (n == 0) {
        return 0;
    }
    if (ss_buf_ensure(b, n) != 0) {
        return -1;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 0;
}

void ss_buf_consume(ss_buf_t *b, size_t n) {
    if (!b) {
        return;
    }
    size_t rem = ss_buf_readable(b);
    if (n >= rem) {
        b->off = 0;
        b->len = 0;
    } else {
        b->off += n;
        if (b->off > 16384 && b->off >= (b->len / 2)) {
            ss_buf_compact(b);
        }
    }
}

int ss_set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

int ss_set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

int ss_set_tcp_nodelay(int fd) {
    int one = 1;
    return setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

int ss_set_nosigpipe(int fd) {
    int one = 1;
    return setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
}

uint64_t ss_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

uint64_t ss_epoch_sec(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec;
}
