#ifndef RATE_WINDOW_H
#define RATE_WINDOW_H

#include <stdint.h>

typedef struct {
    int ready;
    int64_t window_start_ms;
    unsigned int count;
} rate_window_t;

static inline int
rate_window_allow_locked(rate_window_t *window,
                         int64_t now_ms,
                         unsigned int burst,
                         int64_t window_ms) {
    if (!window->ready || now_ms < window->window_start_ms ||
        now_ms - window->window_start_ms >= window_ms) {
        window->ready = 1;
        window->window_start_ms = now_ms;
        window->count = 0;
    }
    if (window->count < burst) {
        window->count++;
        return 1;
    }
    return 0;
}

#endif
