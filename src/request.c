/*
 * This file is part of Open MQTT Modbus Gateway (ommg)
 * https://github.com/ganehag/open-modbusgateway.
 *
 * Copyright (c) 2023 Mikael Ganehag Brorsson.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <modbus/modbus.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <time.h>
#include <unistd.h>

#include "automation.h"
#include "log.h"
#include "mqtt_client.h"
#include "request.h"

unsigned int request_count = 0;
static unsigned int request_limit = DEFAULT_MAX_INFLIGHT_REQUESTS;
static bool request_shutting_down = false;
pthread_mutex_t request_count_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t request_count_cond;
static pthread_once_t request_count_cond_once = PTHREAD_ONCE_INIT;
static int request_count_cond_ready = 0;
static int request_count_cond_monotonic = 0;

static void
request_init_request_count_cond(void) {
    pthread_condattr_t attr;
    int have_attr = pthread_condattr_init(&attr) == 0;
    if (have_attr && pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0) {
        request_count_cond_monotonic = 1;
    }
    if (pthread_cond_init(&request_count_cond, have_attr ? &attr : NULL) == 0) {
        request_count_cond_ready = 1;
    }
    if (have_attr) {
        pthread_condattr_destroy(&attr);
    }
}

static int
request_ensure_request_count_cond(void) {
    pthread_once(&request_count_cond_once, request_init_request_count_cond);
    return request_count_cond_ready ? 0 : -1;
}

#define JOIN_REGS_MAX_BYTES (16U * 1024U * 1024U)

#define INTERNAL_FAILURE_LOG_BURST 5U
#define INTERNAL_FAILURE_LOG_WINDOW_MS 1000

typedef struct serial_transport_lock_entry {
    char *identity;
    pthread_mutex_t mutex;
    struct serial_transport_lock_entry *next;
} serial_transport_lock_entry_t;

#define SERIAL_TRANSPORT_REGISTRY_MAX 256U

static pthread_mutex_t serial_transport_registry_mutex =
    PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t serial_transport_fallback_mutex =
    PTHREAD_MUTEX_INITIALIZER;
static serial_transport_lock_entry_t *serial_transport_registry;
static size_t serial_transport_registry_count;
static int serial_transport_registry_failed;

static pthread_mutex_t internal_failure_log_mutex = PTHREAD_MUTEX_INITIALIZER;
static int internal_failure_log_window_ready = 0;
static int64_t internal_failure_log_window_start_ms = 0;
static unsigned int internal_failure_log_window_count = 0;
static unsigned int internal_failure_log_suppressed = 0;

static int request_monotonic_ms(uint64_t *value);

static void
request_timespec_add_ms(struct timespec *timestamp, unsigned int timeout_ms) {
    timestamp->tv_sec += (time_t)(timeout_ms / 1000U);
    timestamp->tv_nsec += (long)(timeout_ms % 1000U) * 1000000L;
    if (timestamp->tv_nsec >= 1000000000L) {
        timestamp->tv_sec++;
        timestamp->tv_nsec -= 1000000000L;
    }
}

// Allow a bounded burst of internal-write failure logs per second, returning
// how many failures were suppressed since the previous emitted log.
static int
request_allow_internal_failure_log(unsigned int *suppressed) {
    uint64_t now_value = 0;
    int have_clock = request_monotonic_ms(&now_value) == 0;
    int64_t now_ms = have_clock ? (int64_t)now_value : 0;

    pthread_mutex_lock(&internal_failure_log_mutex);
    *suppressed = 0;
    if (!have_clock) {
        *suppressed = internal_failure_log_suppressed;
        internal_failure_log_suppressed = 0;
        pthread_mutex_unlock(&internal_failure_log_mutex);
        return 1;
    }
    if (!internal_failure_log_window_ready ||
        now_ms < internal_failure_log_window_start_ms ||
        now_ms - internal_failure_log_window_start_ms >=
            INTERNAL_FAILURE_LOG_WINDOW_MS) {
        internal_failure_log_window_ready = 1;
        internal_failure_log_window_start_ms = now_ms;
        internal_failure_log_window_count = 0;
    }
    int allowed = 0;
    if (internal_failure_log_window_count < INTERNAL_FAILURE_LOG_BURST) {
        internal_failure_log_window_count++;
        *suppressed = internal_failure_log_suppressed;
        internal_failure_log_suppressed = 0;
        allowed = 1;
    } else if (internal_failure_log_suppressed < UINT_MAX) {
        internal_failure_log_suppressed++;
    }
    pthread_mutex_unlock(&internal_failure_log_mutex);
    return allowed;
}

static modbus_t *
request_modbus_new_rtu_path(const request_t *request, const char *device) {
#ifdef HAVE_MODBUS_RTU_FLOW_CONTROL
    return modbus_new_rtu(device,
                          request->serial_baud,
                          request->serial_parity,
                          request->serial_data_bits,
                          request->serial_stop_bits,
                          0);
#else
    return modbus_new_rtu(device,
                          request->serial_baud,
                          request->serial_parity,
                          request->serial_data_bits,
                          request->serial_stop_bits);
#endif
}

static int
request_modbus_read_registers(modbus_t *ctx,
                              int address,
                              int count,
                              uint16_t *data) {
#ifdef HAVE_MODBUS_UINT16_REGISTER_BUFFERS
    return modbus_read_registers(ctx, address, count, data);
#else
    return modbus_read_registers(ctx, address, count, (uint8_t *)data);
#endif
}

static int
request_modbus_read_input_registers(modbus_t *ctx,
                                    int address,
                                    int count,
                                    uint16_t *data) {
#ifdef HAVE_MODBUS_UINT16_REGISTER_BUFFERS
    return modbus_read_input_registers(ctx, address, count, data);
#else
    return modbus_read_input_registers(ctx, address, count, (uint8_t *)data);
#endif
}

static int
request_modbus_write_bits(modbus_t *ctx,
                          int address,
                          int count,
                          const uint8_t *data) {
#ifdef HAVE_MODBUS_UINT8_BIT_BUFFERS
    return modbus_write_bits(ctx, address, count, data);
#else
    return modbus_write_bits(ctx, address, count, (const uint16_t *)data);
#endif
}

static pthread_mutex_t *
request_serial_transport_lock_for(const request_t *request) {
    char resolved[PATH_MAX];
    const char *identity = request->serial_device;

    // Canonicalize the in-process lock identity so aliases such as
    // /dev/ttyUSB0 and /dev/serial/by-id/... map to the same mutex.
    // Non-existent paths (used by unit tests) fall back to the raw string.
    if (request->serial_device[0] != '\0' &&
        realpath(request->serial_device, resolved) != NULL) {
        identity = resolved;
    }

    pthread_mutex_lock(&serial_transport_registry_mutex);
    for (serial_transport_lock_entry_t *entry = serial_transport_registry;
         entry != NULL;
         entry = entry->next) {
        if (strcmp(entry->identity, identity) == 0) {
            pthread_mutex_unlock(&serial_transport_registry_mutex);
            return &entry->mutex;
        }
    }
    if (serial_transport_registry_failed ||
        serial_transport_registry_count >= SERIAL_TRANSPORT_REGISTRY_MAX) {
        pthread_mutex_unlock(&serial_transport_registry_mutex);
        return &serial_transport_fallback_mutex;
    }

    serial_transport_lock_entry_t *entry = calloc(1, sizeof(*entry));
    char *identity_copy = entry != NULL ? strdup(identity) : NULL;
    if (entry == NULL || identity_copy == NULL) {
        // Once the registry cannot grow, all new identities share the fallback
        // mutex; existing identities keep their dedicated mutex.
        serial_transport_registry_failed = 1;
        goto fallback;
    }
    if (pthread_mutex_init(&entry->mutex, NULL) != 0) {
        serial_transport_registry_failed = 1;
        goto fallback;
    }
    entry->identity = identity_copy;
    entry->next = serial_transport_registry;
    serial_transport_registry = entry;
    serial_transport_registry_count++;
    pthread_mutex_unlock(&serial_transport_registry_mutex);
    return &entry->mutex;

fallback:
    free(identity_copy);
    free(entry);
    pthread_mutex_unlock(&serial_transport_registry_mutex);
    return &serial_transport_fallback_mutex;
}

static void
request_record_transport_lock(const request_t *request, pthread_mutex_t *lock) {
    request_t *mutable_request = (request_t *)request;
    // Remember the exact mutex so unlock cannot drift if a device symlink is
    // retargeted or removed while the lock is held.
    mutable_request->transport_lock = lock;
}

void
request_transport_lock(const request_t *request) {
    if (request == NULL || request->format != 1) {
        return;
    }
    pthread_mutex_t *lock = request_serial_transport_lock_for(request);
    pthread_mutex_lock(lock);
    request_record_transport_lock(request, lock);
}

int
request_transport_lock_until(const request_t *request,
                             unsigned int timeout_ms) {
    if (request == NULL || request->format != 1) {
        return 0;
    }
    if (request_is_shutting_down()) {
        return -1;
    }
    pthread_mutex_t *lock = request_serial_transport_lock_for(request);

    if (timeout_ms == 0) {
        if (pthread_mutex_trylock(lock) != 0) {
            return -1;
        }
        request_record_transport_lock(request, lock);
        return 0;
    }

    struct timespec deadline;
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
        return -1;
    }
    request_timespec_add_ms(&deadline, timeout_ms);

    for (;;) {
        if (request_is_shutting_down()) {
            return -1;
        }
        int result = pthread_mutex_trylock(lock);
        if (result == 0) {
            request_record_transport_lock(request, lock);
            return 0;
        }
        if (result != EBUSY && result != EAGAIN) {
            return -1;
        }

        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            return -1;
        }
        if (now.tv_sec > deadline.tv_sec || (now.tv_sec == deadline.tv_sec &&
                                             now.tv_nsec >= deadline.tv_nsec)) {
            return -1;
        }

        struct timespec remaining = {deadline.tv_sec - now.tv_sec,
                                     deadline.tv_nsec - now.tv_nsec};
        if (remaining.tv_nsec < 0) {
            remaining.tv_sec--;
            remaining.tv_nsec += 1000000000L;
        }
        struct timespec pause = {0, 5000000L};
        if (remaining.tv_sec == 0 && remaining.tv_nsec < pause.tv_nsec) {
            pause = remaining;
        }
        nanosleep(&pause, NULL);
    }
}

void
request_transport_unlock(const request_t *request) {
    if (request == NULL || request->format != 1) {
        return;
    }
    request_t *mutable_request = (request_t *)request;
    if (mutable_request->transport_lock == NULL) {
        return;
    }
    pthread_mutex_unlock(mutable_request->transport_lock);
    mutable_request->transport_lock = NULL;
}

static int
request_monotonic_ms(uint64_t *value) {
    if (value == NULL) {
        return -1;
    }
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return -1;
    }
    *value =
        (uint64_t)now.tv_sec * 1000ULL + (uint64_t)now.tv_nsec / 1000000ULL;
    return 0;
}

static void
request_sleep_ms(unsigned int sleep_ms) {
    struct timespec pause = {(time_t)(sleep_ms / 1000U),
                             (long)(sleep_ms % 1000U) * 1000000L};
    nanosleep(&pause, NULL);
}

static void
request_set_failure_reason(char *failure_reason,
                           size_t failure_reason_size,
                           const char *message) {
    if (failure_reason != NULL && failure_reason_size > 0) {
        snprintf(failure_reason, failure_reason_size, "%s", message);
    }
}

static void
request_set_errno_failure_reason(char *failure_reason,
                                 size_t failure_reason_size,
                                 const char *prefix,
                                 int error) {
    if (failure_reason != NULL && failure_reason_size > 0) {
        snprintf(failure_reason,
                 failure_reason_size,
                 "%s: %s",
                 prefix,
                 strerror(error));
    }
}

static void
request_set_modbus_failure_reason(char *failure_reason,
                                  size_t failure_reason_size) {
    request_set_failure_reason(
        failure_reason, failure_reason_size, modbus_strerror(errno));
}

static int
request_fail_if_shutting_down(char *failure_reason,
                              size_t failure_reason_size) {
    if (!request_is_shutting_down()) {
        return 0;
    }
    request_set_failure_reason(
        failure_reason, failure_reason_size, "shutting down");
    return -1;
}

static int
request_deadline_remaining_ms(uint64_t deadline_ms,
                              unsigned int *remaining_ms) {
    uint64_t now_ms = 0;
    if (request_monotonic_ms(&now_ms) != 0 || remaining_ms == NULL) {
        return -1;
    }
    if (now_ms >= deadline_ms) {
        *remaining_ms = 0;
        return 0;
    }
    uint64_t remaining = deadline_ms - now_ms;
    *remaining_ms = remaining > UINT_MAX ? UINT_MAX : (unsigned int)remaining;
    return 0;
}

static int
request_require_deadline(uint64_t deadline_ms,
                         unsigned int *remaining_ms,
                         char *failure_reason,
                         size_t failure_reason_size) {
    if (request_fail_if_shutting_down(failure_reason, failure_reason_size) !=
        0) {
        return -1;
    }
    if (request_deadline_remaining_ms(deadline_ms, remaining_ms) != 0) {
        request_set_failure_reason(
            failure_reason, failure_reason_size, "monotonic clock unavailable");
        return -1;
    }
    if (*remaining_ms == 0) {
        request_set_failure_reason(
            failure_reason, failure_reason_size, "request timeout expired");
        return -1;
    }
    return 0;
}

static int
request_apply_deadline_timeout(modbus_t *ctx,
                               uint64_t deadline_ms,
                               char *failure_reason,
                               size_t failure_reason_size) {
    unsigned int remaining_ms = 0;
    if (request_require_deadline(
            deadline_ms, &remaining_ms, failure_reason, failure_reason_size) !=
        0) {
        return -1;
    }
    uint32_t seconds = remaining_ms / 1000U;
    uint32_t microseconds = (remaining_ms % 1000U) * 1000U;
    if (modbus_set_response_timeout(ctx, seconds, microseconds) == -1 ||
        // A zero byte timeout makes libmodbus keep using the remaining
        // response timeout across partial reads instead of resetting a fixed
        // per-byte timer indefinitely.
        modbus_set_byte_timeout(ctx, 0, 0) == -1) {
        request_set_modbus_failure_reason(failure_reason, failure_reason_size);
        return -1;
    }
    return 0;
}

// Acquire a cross-process advisory exclusive lock on the actual serial device.
// flock() locks follow the underlying inode, so alias paths resolve to the same
// lock. The descriptor is kept open for the duration of the Modbus transaction.
// O_NONBLOCK avoids blocking on a tty without a carrier; libmodbus opens its
// own descriptor later via request_serial_device_locked_path() so a symlink
// retargeted after this open cannot switch to a different inode.
int
request_serial_device_lock(const request_t *request,
                           unsigned int timeout_ms,
                           int *locked_fd,
                           char *failure_reason,
                           size_t failure_reason_size) {
    if (locked_fd == NULL) {
        return -1;
    }
    *locked_fd = -1;
    if (request == NULL || request->serial_device[0] == '\0') {
        request_set_failure_reason(failure_reason,
                                   failure_reason_size,
                                   "unable to open serial device");
        return -1;
    }
    int fd;
    do {
        fd = open(request->serial_device,
                  O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        request_set_errno_failure_reason(failure_reason,
                                         failure_reason_size,
                                         "unable to open serial device",
                                         errno);
        return -1;
    }

    if (request_fail_if_shutting_down(failure_reason, failure_reason_size) !=
        0) {
        goto fail;
    }
    uint64_t start_ms = 0;
    if (request_monotonic_ms(&start_ms) != 0) {
        request_set_failure_reason(
            failure_reason, failure_reason_size, "monotonic clock unavailable");
        goto fail;
    }
    uint64_t deadline = start_ms + timeout_ms;
    for (;;) {
        if (request_fail_if_shutting_down(failure_reason,
                                          failure_reason_size) != 0) {
            goto fail;
        }
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
            *locked_fd = fd;
            return 0;
        }
        int lock_error = errno;
        if (lock_error != EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
            && lock_error != EWOULDBLOCK
#endif
            && lock_error != EINTR) {
            request_set_errno_failure_reason(failure_reason,
                                             failure_reason_size,
                                             "unable to lock serial device",
                                             lock_error);
            goto fail;
        }

        uint64_t now = 0;
        if (request_monotonic_ms(&now) != 0) {
            request_set_failure_reason(failure_reason,
                                       failure_reason_size,
                                       "monotonic clock unavailable");
            goto fail;
        }
        if (now >= deadline) {
            request_set_failure_reason(
                failure_reason, failure_reason_size, "transport busy");
            goto fail;
        }

        uint64_t remaining = deadline - now;
        request_sleep_ms(remaining < 10 ? (unsigned int)remaining : 10U);
    }

fail:
    close(fd);
    return -1;
}

int
request_serial_device_locked_path(int locked_fd, char *path, size_t path_size) {
    if (locked_fd < 0 || path == NULL || path_size == 0) {
        return -1;
    }
    // Linux keeps the open file pinned at /proc/self/fd/<fd>; opening this
    // path resolves to the exact inode already locked even if the original
    // device node/symlink is replaced or retargeted concurrently. Fail closed
    // if procfs is unavailable instead of falling back to a name lookup.
#if defined(__linux__)
    int written = snprintf(path, path_size, "/proc/self/fd/%d", locked_fd);
    if (written <= 0 || (size_t)written >= path_size) {
        path[0] = '\0';
        return -1;
    }
    if (access(path, F_OK) != 0) {
        path[0] = '\0';
        return -1;
    }
    return 0;
#else
    path[0] = '\0';
    return -1;
#endif
}

void
request_serial_device_unlock(int locked_fd) {
    if (locked_fd < 0) {
        return;
    }
    flock(locked_fd, LOCK_UN);
    close(locked_fd);
}

void
request_begin_shutdown(void) {
    request_ensure_request_count_cond();
    pthread_mutex_lock(&request_count_mutex);
    request_shutting_down = true;
    pthread_mutex_unlock(&request_count_mutex);
}

bool
request_is_shutting_down(void) {
    request_ensure_request_count_cond();
    pthread_mutex_lock(&request_count_mutex);
    bool shutting_down = request_shutting_down;
    pthread_mutex_unlock(&request_count_mutex);
    return shutting_down;
}

int
request_thread_reserve(void) {
    int reserved = 0;

    request_ensure_request_count_cond();
    pthread_mutex_lock(&request_count_mutex);
    if (!request_shutting_down && request_count < request_limit) {
        request_count++;
        reserved = 1;
    }
    pthread_mutex_unlock(&request_count_mutex);

    return reserved;
}

void
request_set_inflight_limit(unsigned int limit) {
    if (limit == 0) {
        return;
    }

    request_ensure_request_count_cond();
    pthread_mutex_lock(&request_count_mutex);
    request_limit = limit;
    pthread_mutex_unlock(&request_count_mutex);
}

int
request_validate_modbus(const request_t *request, int one_based_address) {
    uint32_t max_address =
        one_based_address ? REQUEST_MAX_ADDRESS_ONE_BASED : REQUEST_MAX_ADDRESS;
    if (request == NULL || request->timeout == 0 ||
        request->timeout > REQUEST_MAX_TIMEOUT || request->slave_id == 0 ||
        request->slave_id > REQUEST_MAX_SLAVE_ID ||
        (one_based_address && request->register_addr == 0) ||
        request->register_addr > max_address) {
        return -1;
    }

    int is_read = request_function_is_read(request->function);
    if (!is_read && !request_function_is_write(request->function)) {
        return -1;
    }

    if (is_read) {
        if (request->register_count == 0 ||
            request->register_count > REQUEST_MAX_READ_REGISTERS) {
            return -1;
        }
    } else if (request_function_is_multi_write(request->function)) {
        if (request->register_count == 0 ||
            request->register_count > REQUEST_MAX_WRITE_REGISTERS) {
            return -1;
        }
    } else if (request->function == 5 && request->register_count > 1) {
        return -1;
    }

    if (request_function_uses_block_count(request->function)) {
        uint32_t last_address =
            request->register_addr + request->register_count - 1;
        if (last_address > max_address) {
            return -1;
        }
    }

    return 0;
}

static void
request_fill_shutdown_signal_mask(sigset_t *signals) {
    sigemptyset(signals);
    sigaddset(signals, SIGINT);
    sigaddset(signals, SIGTERM);
    sigaddset(signals, SIGHUP);
}

int
request_worker_create(pthread_t *thread, request_t *request) {
    if (thread == NULL || request == NULL) {
        return EINVAL;
    }
    sigset_t blocked_signals;
    sigset_t previous_mask;
    request_fill_shutdown_signal_mask(&blocked_signals);
    // Block process-directed signals before creating the worker so they can
    // never be delivered to a newly started worker before it masks them.
    int mask_result =
        pthread_sigmask(SIG_BLOCK, &blocked_signals, &previous_mask);
    if (mask_result != 0) {
        return mask_result;
    }
    int create_result = pthread_create(thread, NULL, &handle_request, request);
    (void)pthread_sigmask(SIG_SETMASK, &previous_mask, NULL);
    return create_result;
}

int
request_submit_internal(request_t *request) {
    if (request == NULL) {
        return -1;
    }
    if (!request_thread_reserve()) {
        return -1;
    }
    pthread_t thread;
    if (request_worker_create(&thread, request) != 0) {
        request_thread_release();
        return -1;
    }
    return 0;
}

void
request_thread_release(void) {
    int cond_ready = request_ensure_request_count_cond() == 0;
    pthread_mutex_lock(&request_count_mutex);
    if (request_count > 0) {
        request_count--;
    }
    if (request_count == 0 && cond_ready) {
        pthread_cond_broadcast(&request_count_cond);
    }
    pthread_mutex_unlock(&request_count_mutex);
}

int
request_wait_for_completion(unsigned int timeout_ms) {
    if (request_ensure_request_count_cond() != 0) {
        return -1;
    }

    struct timespec deadline;
    clockid_t clock_id =
        request_count_cond_monotonic ? CLOCK_MONOTONIC : CLOCK_REALTIME;
    if (clock_gettime(clock_id, &deadline) != 0) {
        return -1;
    }
    request_timespec_add_ms(&deadline, timeout_ms);

    pthread_mutex_lock(&request_count_mutex);
    while (request_count > 0) {
        int result = pthread_cond_timedwait(
            &request_count_cond, &request_count_mutex, &deadline);
        if (result != 0) {
            pthread_mutex_unlock(&request_count_mutex);
            return -1;
        }
    }
    pthread_mutex_unlock(&request_count_mutex);
    return 0;
}

char *
join_regs_str(const size_t datalen, const uint16_t *data, const char *sep) {
    if (datalen == 0 || data == NULL || sep == NULL) {
        return NULL;
    }

    size_t lensep = strlen(sep);
    if (datalen > (SIZE_MAX - 1) / 5) {
        return NULL;
    }
    size_t max_size = datalen * 5;
    if (datalen > 1 && lensep > 0) {
        if (datalen - 1 > (SIZE_MAX - 1 - max_size) / lensep) {
            return NULL;
        }
        max_size += (datalen - 1) * lensep;
    }
    if (max_size + 1 > JOIN_REGS_MAX_BYTES) {
        return NULL;
    }

    char *joined = malloc(max_size + 1);
    if (joined == NULL) {
        return NULL;
    }

    size_t sz = 0;
    char buff[6];
    for (size_t i = 0; i < datalen; i++) {
        if (i > 0 && lensep > 0) {
            memcpy(joined + sz, sep, lensep);
            sz += lensep;
        }
        int len = snprintf(buff, sizeof(buff), "%u", (unsigned int)data[i]);
        if (len < 0 || (size_t)len >= sizeof(buff)) {
            free(joined);
            return NULL;
        }
        memcpy(joined + sz, buff, (size_t)len);
        sz += (size_t)len;
    }
    joined[sz] = '\0';

    return joined;
}

static int
request_readback_mismatch(char *failure_reason,
                          size_t failure_reason_size,
                          uint32_t register_addr,
                          uint16_t expected) {
    // Never include the actual device value: write-only rules could otherwise
    // disclose register contents through a failed verified write.
    snprintf(failure_reason,
             failure_reason_size,
             "readback mismatch at register %u: expected %u",
             register_addr + 1,
             expected);
    return -1;
}

static int
request_verify_read_result(int read_result,
                           int expected,
                           int read_errno,
                           char *failure_reason,
                           size_t failure_reason_size) {
    if (read_result == -1) {
        snprintf(failure_reason,
                 failure_reason_size,
                 "readback failed: %s",
                 modbus_strerror(read_errno));
        return -1;
    }
    if (read_result != expected) {
        snprintf(failure_reason,
                 failure_reason_size,
                 "readback failed: incomplete Modbus response");
        return -1;
    }
    return 0;
}

static int
request_expected_result_count(const request_t *request) {
    return request->function == 5 || request->function == 6
               ? 1
               : request->register_count;
}

static int
request_verify_write(modbus_t *ctx,
                     const request_t *request,
                     uint8_t *coil_data,
                     char *failure_reason,
                     size_t failure_reason_size) {
    uint16_t readback[REQUEST_MAX_READ_REGISTERS];
    int expected = request_expected_result_count(request);
    int read_result = -1;

    switch (request->function) {
    case 5:
        read_result =
            modbus_read_bits(ctx, (int)request->register_addr, 1, coil_data);
        break;
    case 6:
        read_result = request_modbus_read_registers(
            ctx, (int)request->register_addr, 1, readback);
        break;
    case 15:
        read_result = modbus_read_bits(ctx,
                                       (int)request->register_addr,
                                       request->register_count,
                                       coil_data);
        break;
    case 16:
        read_result = request_modbus_read_registers(ctx,
                                                    (int)request->register_addr,
                                                    request->register_count,
                                                    readback);
        break;
    default:
        snprintf(failure_reason,
                 failure_reason_size,
                 "readback failed: unsupported function");
        return -1;
    }

    if (request_verify_read_result(read_result,
                                   expected,
                                   errno,
                                   failure_reason,
                                   failure_reason_size) != 0) {
        return -1;
    }

    if (request->function == 5) {
        uint16_t expected_bit = request->register_count > 0 ? 1 : 0;
        uint16_t actual_bit = coil_data[0] != 0 ? 1 : 0;
        if (actual_bit != expected_bit) {
            return request_readback_mismatch(failure_reason,
                                             failure_reason_size,
                                             request->register_addr,
                                             expected_bit);
        }
        return 0;
    }
    if (request->function == 15) {
        for (uint16_t i = 0; i < request->register_count; i++) {
            uint16_t expected_coil = request->data[i] != 0 ? 1 : 0;
            uint16_t actual_coil = coil_data[i] != 0 ? 1 : 0;
            if (actual_coil != expected_coil) {
                return request_readback_mismatch(failure_reason,
                                                 failure_reason_size,
                                                 request->register_addr + i,
                                                 expected_coil);
            }
        }
        return 0;
    }
    if (request->function == 6) {
        if (readback[0] != request->register_count) {
            return request_readback_mismatch(failure_reason,
                                             failure_reason_size,
                                             request->register_addr,
                                             request->register_count);
        }
        return 0;
    }
    for (uint16_t i = 0; i < request->register_count; i++) {
        if (readback[i] != request->data[i]) {
            return request_readback_mismatch(failure_reason,
                                             failure_reason_size,
                                             request->register_addr + i,
                                             request->data[i]);
        }
    }
    return 0;
}

static void
request_log_internal_failure(const request_t *req, const char *failure_reason) {
    unsigned int suppressed = 0;
    if (!request_allow_internal_failure_log(&suppressed)) {
        return;
    }
    char suppressed_note[48] = "";
    if (suppressed > 0) {
        snprintf(suppressed_note,
                 sizeof(suppressed_note),
                 " (%u similar failure(s) suppressed)",
                 suppressed);
    }
    flog(NULL,
         "internal Modbus request failed (function %hhu, address %u, count "
         "%hu): %s%s\n",
         req->function,
         req->register_addr + 1,
         req->register_count,
         failure_reason,
         suppressed_note);
}

static int
request_open_modbus(request_t *req,
                    uint64_t deadline_ms,
                    modbus_t **ctx_out,
                    int *serial_lock_fd,
                    char *failure_reason,
                    size_t failure_reason_size) {
    modbus_t *ctx = NULL;
    *ctx_out = NULL;
    if (req->format == 1) {
        unsigned int remaining_ms = 0;
        if (request_require_deadline(deadline_ms,
                                     &remaining_ms,
                                     failure_reason,
                                     failure_reason_size) != 0) {
            return -1;
        }
        if (request_transport_lock_until(req, remaining_ms) != 0) {
            request_set_failure_reason(failure_reason,
                                       failure_reason_size,
                                       request_is_shutting_down()
                                           ? "shutting down"
                                           : "transport busy");
            return -1;
        }
        if (request_require_deadline(deadline_ms,
                                     &remaining_ms,
                                     failure_reason,
                                     failure_reason_size) != 0) {
            return -1;
        }
        if (request_serial_device_lock(req,
                                       remaining_ms,
                                       serial_lock_fd,
                                       failure_reason,
                                       failure_reason_size) != 0) {
            return -1;
        }
        char serial_path[64];
        if (request_serial_device_locked_path(
                *serial_lock_fd, serial_path, sizeof(serial_path)) != 0) {
            request_set_failure_reason(
                failure_reason,
                failure_reason_size,
                "unable to resolve locked serial device");
            return -1;
        }
        ctx = request_modbus_new_rtu_path(req, serial_path);
    } else {
        if (req->ip_type == IP_TYPE_HOSTNAME && req->resolved_ip[0] == '\0') {
            request_set_failure_reason(failure_reason,
                                       failure_reason_size,
                                       "unresolved hostname target");
            return -1;
        }
        const char *target =
            req->resolved_ip[0] != '\0' ? req->resolved_ip : req->ip;
        ctx = modbus_new_tcp_pi(target, req->port);
    }

    *ctx_out = ctx;
    if (ctx == NULL) {
        request_set_modbus_failure_reason(failure_reason, failure_reason_size);
        return -1;
    }

    // libmodbus uses the response timeout for TCP connect attempts and each
    // subsequent transaction, so refresh it from the shared request deadline
    // before every blocking phase.
    if (request_apply_deadline_timeout(
            ctx, deadline_ms, failure_reason, failure_reason_size) != 0) {
        return -1;
    }
    if (modbus_set_slave(ctx, req->slave_id) == -1) {
        request_set_modbus_failure_reason(failure_reason, failure_reason_size);
        return -1;
    }
    if (modbus_connect(ctx) == -1) {
        request_set_modbus_failure_reason(failure_reason, failure_reason_size);
        return -1;
    }
    if (request_apply_deadline_timeout(
            ctx, deadline_ms, failure_reason, failure_reason_size) != 0) {
        return -1;
    }
    return 0;
}

static int
request_execute_modbus(modbus_t *ctx,
                       request_t *req,
                       uint64_t deadline_ms,
                       char *failure_reason,
                       size_t failure_reason_size) {
    uint8_t coil_data[REQUEST_MAX_READ_REGISTERS] = {0};
    int register_addr = (int)req->register_addr;
    int result = -1;

    switch (req->function) {
    case 1:
    case 2:
        result = req->function == 1
                     ? modbus_read_bits(
                           ctx, register_addr, req->register_count, coil_data)
                     : modbus_read_input_bits(
                           ctx, register_addr, req->register_count, coil_data);
        for (int i = 0; result != -1 && i < result && i < req->register_count;
             i++) {
            req->data[i] = coil_data[i];
        }
        break;
    case 3:
        result = request_modbus_read_registers(
            ctx, register_addr, req->register_count, req->data);
        break;
    case 4:
        result = request_modbus_read_input_registers(
            ctx, register_addr, req->register_count, req->data);
        break;
    case 5:
        result = modbus_write_bit(
            ctx, register_addr, req->register_count > 0 ? TRUE : FALSE);
        break;
    case 6:
        result = modbus_write_register(ctx, register_addr, req->register_count);
        break;
    case 15:
        for (int i = 0; i < req->register_count; i++) {
            coil_data[i] = req->data[i] > 0 ? TRUE : FALSE;
        }
        result = request_modbus_write_bits(
            ctx, register_addr, req->register_count, coil_data);
        break;
    case 16:
        result = modbus_write_registers(
            ctx, register_addr, req->register_count, req->data);
        break;
    default:
        request_set_failure_reason(
            failure_reason, failure_reason_size, "invalid Modbus function");
        return -1;
    }
    if (result == -1) {
        request_set_modbus_failure_reason(failure_reason, failure_reason_size);
        return -1;
    }
    if (result != request_expected_result_count(req)) {
        request_set_failure_reason(
            failure_reason, failure_reason_size, "incomplete Modbus response");
        return -1;
    }
    if ((req->flags & REQUEST_FLAG_VERIFY) != 0) {
        if (request_apply_deadline_timeout(
                ctx, deadline_ms, failure_reason, failure_reason_size) != 0 ||
            request_verify_write(
                ctx, req, coil_data, failure_reason, failure_reason_size) !=
                0) {
            return -1;
        }
    }
    return 0;
}

void *
handle_request(void *arg) {
    modbus_t *ctx = NULL;
    request_t *req = (request_t *)arg;
    int succeeded = 0;
    int serial_lock_fd = -1;
    char failure_reason[128] = "request failed";

    // Worker threads inherit the main unblocked signal mask. Block shutdown
    // signals here so process-directed SIGINT/SIGTERM/SIGHUP are delivered to
    // the main thread, which owns signal handling, log reopen, and shutdown.
    sigset_t blocked_signals;
    request_fill_shutdown_signal_mask(&blocked_signals);
    pthread_sigmask(SIG_BLOCK, &blocked_signals, NULL);

    pthread_detach(pthread_self());

    uint64_t deadline_ms = 0;
    if (request_monotonic_ms(&deadline_ms) != 0) {
        request_set_failure_reason(failure_reason,
                                   sizeof(failure_reason),
                                   "monotonic clock unavailable");
        goto modbus_cleanup;
    }
    deadline_ms += (uint64_t)req->timeout * 1000U;

    // Emit verbose acceptance from the worker so a failed pthread_create never
    // reports ACCEPTED, and ACCEPTED is always published before the final
    // OK/ERROR reply.
    if (!req->internal && (req->flags & REQUEST_FLAG_VERBOSE) != 0) {
        mqtt_reply_state(req->mosq,
                         req->response_topic,
                         req->cookie,
                         "ACCEPTED",
                         req->response_qos,
                         false);
    }

    if (request_fail_if_shutting_down(failure_reason, sizeof(failure_reason)) !=
        0) {
        goto modbus_cleanup;
    }

    if (request_open_modbus(req,
                            deadline_ms,
                            &ctx,
                            &serial_lock_fd,
                            failure_reason,
                            sizeof(failure_reason)) != 0) {
        goto modbus_cleanup;
    }
    if (request_execute_modbus(
            ctx, req, deadline_ms, failure_reason, sizeof(failure_reason)) !=
        0) {
        goto modbus_cleanup;
    }
    succeeded = 1;

modbus_cleanup:
    // Internal write successes are reported through on_internal_write events,
    // so only log failures here. Failure logs are capped to a small burst per
    // second (shared safely across worker threads) to keep repeated failures
    // from flooding the gateway log; suppressed counts are reported on the
    // next emitted failure log.
    if (req->internal && !succeeded) {
        request_log_internal_failure(req, failure_reason);
    }
    // Modbus clean-up
    if (ctx != NULL) {
        modbus_close(ctx);
        modbus_free(ctx);
    }
    if (serial_lock_fd >= 0) {
        request_serial_device_unlock(serial_lock_fd);
    }
    request_transport_unlock(req);

    automation_queue_modbus_result(req, succeeded, failure_reason);

    free(req);

    request_thread_release();

    pthread_exit(NULL);
}
