#include "event/loop.h"

#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/time.h>
#include <unistd.h>

#define SS_MAX_EVENTS 256
#define SS_MAX_SIGNALS 8

typedef struct {
    int signo;
    ss_signal_cb cb;
    void *arg;
} ss_sig_entry_t;

typedef struct {
    ss_io_t *w;
    uint32_t events;
} coalesced_io_t;

struct ss_loop {
    int kq;
    bool running;
    uintptr_t next_timer_id;
    ss_sig_entry_t sigs[SS_MAX_SIGNALS];
    size_t sig_count;

    /* Active dispatch batch tracked on the loop so ss_io_stop / ss_timer_stop
       can invalidate pending pointers before the caller frees them (prevents UAF). */
    ss_timer_t *cur_timers[SS_MAX_EVENTS];
    size_t cur_timer_count;
    coalesced_io_t cur_ios[SS_MAX_EVENTS];
    size_t cur_io_count;
};

ss_loop_t *ss_loop_create(void) {
    signal(SIGPIPE, SIG_IGN);
    ss_loop_t *loop = (ss_loop_t *)calloc(1, sizeof(*loop));
    if (!loop) {
        return NULL;
    }
    loop->kq = kqueue();
    if (loop->kq < 0) {
        free(loop);
        return NULL;
    }
    ss_set_cloexec(loop->kq);
    loop->next_timer_id = 1;
    return loop;
}

void ss_loop_destroy(ss_loop_t *loop) {
    if (!loop) {
        return;
    }
    if (loop->kq >= 0) {
        close(loop->kq);
    }
    free(loop);
}

void ss_loop_stop(ss_loop_t *loop) {
    if (loop) {
        loop->running = false;
    }
}

int ss_io_start(ss_loop_t *loop, ss_io_t *w, int fd, uint32_t events, ss_io_cb cb, void *arg) {
    if (!loop || !w || fd < 0 || !cb) {
        return -1;
    }
    memset(w, 0, sizeof(*w));
    w->fd = fd;
    w->cb = cb;
    w->arg = arg;
    w->active = true;
    return ss_io_mod(loop, w, events);
}

int ss_io_mod(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    if (!loop || !w || !w->active || w->fd < 0) {
        return -1;
    }
    struct kevent changes[2];
    int n = 0;

    uint32_t cur = w->events;
    if ((events & SS_EV_READ) && !(cur & SS_EV_READ)) {
        EV_SET(&changes[n++], (uintptr_t)w->fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, w);
    } else if (!(events & SS_EV_READ) && (cur & SS_EV_READ)) {
        EV_SET(&changes[n++], (uintptr_t)w->fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    }

    if ((events & SS_EV_WRITE) && !(cur & SS_EV_WRITE)) {
        EV_SET(&changes[n++], (uintptr_t)w->fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, w);
    } else if (!(events & SS_EV_WRITE) && (cur & SS_EV_WRITE)) {
        EV_SET(&changes[n++], (uintptr_t)w->fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    }

    if (n > 0) {
        if (kevent(loop->kq, changes, n, NULL, 0, NULL) < 0) {
            if (errno != ENOENT && errno != EBADF) {
                return -1;
            }
        }
    }
    w->events = events;
    return 0;
}

void ss_io_stop(ss_loop_t *loop, ss_io_t *w) {
    if (!loop || !w) {
        return;
    }
    /* Scrub any pending delivery for this watcher in the active batch before caller frees it */
    for (size_t i = 0; i < loop->cur_io_count; i++) {
        if (loop->cur_ios[i].w == w) {
            loop->cur_ios[i].w = NULL;
        }
    }
    if (!w->active) {
        return;
    }
    struct kevent changes[2];
    int n = 0;
    if (w->events & SS_EV_READ) {
        EV_SET(&changes[n++], (uintptr_t)w->fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    }
    if (w->events & SS_EV_WRITE) {
        EV_SET(&changes[n++], (uintptr_t)w->fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    }
    if (n > 0 && w->fd >= 0) {
        kevent(loop->kq, changes, n, NULL, 0, NULL);
    }
    w->events = SS_EV_NONE;
    w->active = false;
    w->fd = -1;
}

int ss_timer_start(ss_loop_t *loop, ss_timer_t *t, uint64_t interval_ms, bool repeat, ss_timer_cb cb, void *arg) {
    if (!loop || !t || !cb) {
        return -1;
    }
    if (t->active) {
        ss_timer_stop(loop, t);
    }
    memset(t, 0, sizeof(*t));
    t->id = loop->next_timer_id++;
    t->interval_ms = interval_ms;
    t->repeat = repeat;
    t->cb = cb;
    t->arg = arg;
    t->active = true;

    struct kevent ev;
    uint16_t flags = EV_ADD | EV_ENABLE | (repeat ? 0 : EV_ONESHOT);
    EV_SET(&ev, t->id, EVFILT_TIMER, flags, 0, (intptr_t)interval_ms, t);
    if (kevent(loop->kq, &ev, 1, NULL, 0, NULL) < 0) {
        t->active = false;
        return -1;
    }
    return 0;
}

void ss_timer_stop(ss_loop_t *loop, ss_timer_t *t) {
    if (!loop || !t) {
        return;
    }
    /* Scrub any pending delivery for this timer in the active batch before caller frees it */
    for (size_t i = 0; i < loop->cur_timer_count; i++) {
        if (loop->cur_timers[i] == t) {
            loop->cur_timers[i] = NULL;
        }
    }
    if (!t->active) {
        return;
    }
    struct kevent ev;
    EV_SET(&ev, t->id, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
    kevent(loop->kq, &ev, 1, NULL, 0, NULL);
    t->active = false;
}

int ss_loop_on_signal(ss_loop_t *loop, int signo, ss_signal_cb cb, void *arg) {
    if (!loop || !cb || loop->sig_count >= SS_MAX_SIGNALS) {
        return -1;
    }
    signal(signo, SIG_IGN);
    struct kevent ev;
    EV_SET(&ev, (uintptr_t)signo, EVFILT_SIGNAL, EV_ADD | EV_ENABLE, 0, 0, NULL);
    if (kevent(loop->kq, &ev, 1, NULL, 0, NULL) < 0) {
        return -1;
    }
    loop->sigs[loop->sig_count].signo = signo;
    loop->sigs[loop->sig_count].cb = cb;
    loop->sigs[loop->sig_count].arg = arg;
    loop->sig_count++;
    return 0;
}

int ss_loop_run(ss_loop_t *loop) {
    if (!loop) {
        return -1;
    }
    loop->running = true;
    struct kevent events[SS_MAX_EVENTS];

    while (loop->running) {
        struct timespec timeout = { .tv_sec = 1, .tv_nsec = 0 };
        int nev = kevent(loop->kq, NULL, 0, events, SS_MAX_EVENTS, &timeout);
        if (nev < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }

        /* Phase 1: Collect all events before invoking any callback so no watcher/timer
           can be freed mid-collection. */
        int pending_sigs[SS_MAX_EVENTS];
        size_t pending_sig_count = 0;
        loop->cur_timer_count = 0;
        loop->cur_io_count = 0;

        for (int i = 0; i < nev; i++) {
            struct kevent *kev = &events[i];
            if (kev->filter == EVFILT_SIGNAL) {
                pending_sigs[pending_sig_count++] = (int)kev->ident;
            } else if (kev->filter == EVFILT_TIMER) {
                ss_timer_t *t = (ss_timer_t *)kev->udata;
                if (t && t->active) {
                    loop->cur_timers[loop->cur_timer_count++] = t;
                }
            } else if (kev->filter == EVFILT_READ || kev->filter == EVFILT_WRITE) {
                ss_io_t *w = (ss_io_t *)kev->udata;
                if (!w || !w->active) {
                    continue;
                }
                uint32_t ev_mask = (kev->filter == EVFILT_READ) ? SS_EV_READ : SS_EV_WRITE;
                if (kev->flags & EV_EOF)   ev_mask |= SS_EV_EOF;
                if (kev->flags & EV_ERROR) ev_mask |= SS_EV_ERROR;

                bool merged = false;
                for (size_t j = 0; j < loop->cur_io_count; j++) {
                    if (loop->cur_ios[j].w == w) {
                        loop->cur_ios[j].events |= ev_mask;
                        merged = true;
                        break;
                    }
                }
                if (!merged) {
                    loop->cur_ios[loop->cur_io_count].w = w;
                    loop->cur_ios[loop->cur_io_count].events = ev_mask;
                    loop->cur_io_count++;
                }
            }
        }

        /* Phase 2: Dispatch signals, then timers, then coalesced IO events.
           Any ss_io_stop / ss_timer_stop called by an earlier callback scrubs the
           corresponding entry in cur_ios / cur_timers to NULL, preventing UAF. */
        for (size_t i = 0; i < pending_sig_count && loop->running; i++) {
            int signo = pending_sigs[i];
            for (size_t s = 0; s < loop->sig_count; s++) {
                if (loop->sigs[s].signo == signo && loop->sigs[s].cb) {
                    loop->sigs[s].cb(loop, signo, loop->sigs[s].arg);
                }
            }
        }

        for (size_t i = 0; i < loop->cur_timer_count && loop->running; i++) {
            ss_timer_t *t = loop->cur_timers[i];
            loop->cur_timers[i] = NULL;
            if (t && t->active && t->cb) {
                if (!t->repeat) {
                    t->active = false;
                }
                t->cb(loop, t);
            }
        }

        for (size_t j = 0; j < loop->cur_io_count && loop->running; j++) {
            ss_io_t *w = loop->cur_ios[j].w;
            uint32_t ev_mask = loop->cur_ios[j].events;
            loop->cur_ios[j].w = NULL;
            if (w && w->active && w->cb) {
                w->cb(loop, w, ev_mask);
            }
        }

        loop->cur_timer_count = 0;
        loop->cur_io_count = 0;
    }
    return 0;
}
