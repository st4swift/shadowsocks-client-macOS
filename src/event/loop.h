#ifndef SS2022_EVENT_LOOP_H
#define SS2022_EVENT_LOOP_H

#include "ss2022.h"

#define SS_EV_NONE  0
#define SS_EV_READ  (1 << 0)
#define SS_EV_WRITE (1 << 1)
#define SS_EV_EOF   (1 << 2)
#define SS_EV_ERROR (1 << 3)

typedef struct ss_loop ss_loop_t;
typedef struct ss_io ss_io_t;
typedef struct ss_timer ss_timer_t;

typedef void (*ss_io_cb)(ss_loop_t *loop, ss_io_t *watcher, uint32_t events);
typedef void (*ss_timer_cb)(ss_loop_t *loop, ss_timer_t *timer);
typedef void (*ss_signal_cb)(ss_loop_t *loop, int signo, void *arg);

struct ss_io {
    int fd;
    uint32_t events;
    ss_io_cb cb;
    void *arg;
    bool active;
};

struct ss_timer {
    uintptr_t id;
    uint64_t interval_ms;
    bool repeat;
    bool active;
    ss_timer_cb cb;
    void *arg;
};

ss_loop_t *ss_loop_create(void);
void ss_loop_destroy(ss_loop_t *loop);
void ss_loop_stop(ss_loop_t *loop);
int  ss_loop_run(ss_loop_t *loop);

int  ss_io_start(ss_loop_t *loop, ss_io_t *w, int fd, uint32_t events, ss_io_cb cb, void *arg);
int  ss_io_mod(ss_loop_t *loop, ss_io_t *w, uint32_t events);
void ss_io_stop(ss_loop_t *loop, ss_io_t *w);

int  ss_timer_start(ss_loop_t *loop, ss_timer_t *t, uint64_t interval_ms, bool repeat, ss_timer_cb cb, void *arg);
void ss_timer_stop(ss_loop_t *loop, ss_timer_t *t);

int  ss_loop_on_signal(ss_loop_t *loop, int signo, ss_signal_cb cb, void *arg);

#endif /* SS2022_EVENT_LOOP_H */
