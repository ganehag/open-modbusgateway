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

uint16_t request_count = 0;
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

#define SERIAL_TRANSPORT_LOCKS 32
#define INTERNAL_FAILURE_LOG_BURST 5U
#define INTERNAL_FAILURE_LOG_WINDOW_MS 1000

static pthread_mutex_t serial_transport_locks[SERIAL_TRANSPORT_LOCKS];
static pthread_once_t serial_transport_locks_once = PTHREAD_ONCE_INIT;

static pthread_mutex_t internal_failure_log_mutex = PTHREAD_MUTEX_INITIALIZER;
static int internal_failure_log_window_ready = 0;
static int64_t internal_failure_log_window_start_ms = 0;
static unsigned int internal_failure_log_window_count = 0;
static unsigned int internal_failure_log_suppressed = 0;

// Allow a bounded burst of internal-write failure logs per second, returning
// how many failures were suppressed since the previous emitted log.
static int
request_allow_internal_failure_log(unsigned int *suppressed) {
    struct timespec now;
    int have_clock = clock_gettime(CLOCK_MONOTONIC, &now) == 0;
    int64_t now_ms =
        have_clock ? (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000 : 0;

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

static void
request_init_serial_transport_locks(void) {
    for (size_t i = 0; i < SERIAL_TRANSPORT_LOCKS; i++) {
        pthread_mutex_init(&serial_transport_locks[i], NULL);
    }
}

static unsigned long
request_hash_update(unsigned long hash, const void *data, size_t length) {
    const unsigned char *bytes = (const unsigned char *)data;
    for (size_t i = 0; i < length; i++) {
        hash = ((hash << 5) + hash) + bytes[i];
    }
    return hash;
}

static size_t
request_serial_transport_lock_index(const request_t *request) {
    unsigned long hash = 5381;
    char resolved[PATH_MAX];
    const char *identity = request->serial_device;

    // Canonicalize the in-process lock identity so aliases such as
    // /dev/ttyUSB0 and /dev/serial/by-id/... map to the same mutex.
    // Non-existent paths (used by unit tests) fall back to the raw string.
    if (request->serial_device[0] != '\0' &&
        realpath(request->serial_device, resolved) != NULL) {
        identity = resolved;
    }
    hash = request_hash_update(hash, identity, strlen(identity));
    return hash % SERIAL_TRANSPORT_LOCKS;
}

void
request_transport_lock(const request_t *request) {
    if (request == NULL || request->format != 1) {
        return;
    }
    pthread_once(&serial_transport_locks_once,
                 request_init_serial_transport_locks);
    size_t index = request_serial_transport_lock_index(request);
    pthread_mutex_lock(&serial_transport_locks[index]);
    // Remember the exact mutex so unlock cannot drift if a device symlink is
    // retargeted or removed while the lock is held.
    request_t *mutable_request = (request_t *)request;
    mutable_request->transport_lock_index = index;
    mutable_request->transport_lock_held = true;
}

int
request_transport_lock_until(const request_t *request,
                             unsigned int timeout_ms) {
    if (request == NULL || request->format != 1) {
        return 0;
    }
    pthread_once(&serial_transport_locks_once,
                 request_init_serial_transport_locks);
    size_t index = request_serial_transport_lock_index(request);
    pthread_mutex_t *lock = &serial_transport_locks[index];

    if (timeout_ms == 0) {
        if (pthread_mutex_trylock(lock) != 0) {
            return -1;
        }
        request_t *mutable_request = (request_t *)request;
        mutable_request->transport_lock_index = index;
        mutable_request->transport_lock_held = true;
        return 0;
    }

    struct timespec deadline;
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
        return -1;
    }
    deadline.tv_sec += (time_t)(timeout_ms / 1000U);
    deadline.tv_nsec += (long)(timeout_ms % 1000U) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }

    for (;;) {
        int result = pthread_mutex_trylock(lock);
        if (result == 0) {
            request_t *mutable_request = (request_t *)request;
            mutable_request->transport_lock_index = index;
            mutable_request->transport_lock_held = true;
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
        struct timespec pause = {0, 1000000L};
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
    if (!mutable_request->transport_lock_held) {
        return;
    }
    size_t index = mutable_request->transport_lock_index;
    if (index < SERIAL_TRANSPORT_LOCKS) {
        pthread_mutex_unlock(&serial_transport_locks[index]);
    }
    mutable_request->transport_lock_held = false;
    mutable_request->transport_lock_index = 0;
}

static uint64_t
request_monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    return (uint64_t)now.tv_sec * 1000ULL + (uint64_t)now.tv_nsec / 1000000ULL;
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
        if (failure_reason != NULL && failure_reason_size > 0) {
            snprintf(failure_reason,
                     failure_reason_size,
                     "unable to open serial device: %s",
                     strerror(errno));
        }
        return -1;
    }

    uint64_t deadline = request_monotonic_ms() + timeout_ms;
    for (;;) {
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
            if (failure_reason != NULL && failure_reason_size > 0) {
                snprintf(failure_reason,
                         failure_reason_size,
                         "unable to lock serial device: %s",
                         strerror(lock_error));
            }
            close(fd);
            return -1;
        }

        uint64_t now = request_monotonic_ms();
        if (now >= deadline) {
            request_set_failure_reason(
                failure_reason, failure_reason_size, "transport busy");
            close(fd);
            return -1;
        }

        uint64_t remaining = deadline - now;
        request_sleep_ms(remaining < 10 ? (unsigned int)remaining : 10U);
    }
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
    if (request == NULL || request->timeout == 0 || request->timeout > 999 ||
        request->slave_id == 0 || request->slave_id > 247 ||
        (one_based_address && request->register_addr == 0) ||
        request->register_addr > (one_based_address ? 65536U : 65535U)) {
        return -1;
    }

    if (request->function != 1 && request->function != 2 &&
        request->function != 3 && request->function != 4 &&
        request->function != 5 && request->function != 6 &&
        request->function != 15 && request->function != 16) {
        return -1;
    }

    if (request->function >= 1 && request->function <= 4) {
        if (request->register_count == 0 || request->register_count > 125) {
            return -1;
        }
    } else if (request->function == 15 || request->function == 16) {
        if (request->register_count == 0 || request->register_count > 123) {
            return -1;
        }
    } else if (request->function == 5 && request->register_count > 1) {
        return -1;
    }

    if (request->function <= 4 || request->function == 15 ||
        request->function == 16) {
        uint32_t last_address =
            request->register_addr + request->register_count - 1;
        if (last_address > (one_based_address ? 65536U : 65535U)) {
            return -1;
        }
    }

    return 0;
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
    if (pthread_create(&thread, NULL, &handle_request, request) != 0) {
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
    deadline.tv_sec += timeout_ms / 1000;
    deadline.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }

    pthread_mutex_lock(&request_count_mutex);
    while (request_count > 0) {
        int result = pthread_cond_timedwait(
            &request_count_cond, &request_count_mutex, &deadline);
        if (result == ETIMEDOUT) {
            pthread_mutex_unlock(&request_count_mutex);
            return -1;
        }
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
request_verify_write(modbus_t *ctx,
                     const request_t *request,
                     uint8_t *coil_data,
                     char *failure_reason,
                     size_t failure_reason_size) {
    uint16_t readback[125];
    int read_result = -1;

    switch (request->function) {
    case 5: {
        read_result =
            modbus_read_bits(ctx, (int)request->register_addr, 1, coil_data);
        if (read_result == -1) {
            snprintf(failure_reason,
                     failure_reason_size,
                     "readback failed: %s",
                     modbus_strerror(errno));
            return -1;
        }
        if (read_result != 1) {
            snprintf(failure_reason,
                     failure_reason_size,
                     "readback failed: incomplete Modbus response");
            return -1;
        }
        uint16_t expected = request->register_count > 0 ? 1 : 0;
        uint16_t actual = coil_data[0] != 0 ? 1 : 0;
        if (actual != expected) {
            return request_readback_mismatch(failure_reason,
                                             failure_reason_size,
                                             request->register_addr,
                                             expected);
        }
        return 0;
    }
    case 6:
        read_result = request_modbus_read_registers(
            ctx, (int)request->register_addr, 1, readback);
        if (read_result == -1) {
            snprintf(failure_reason,
                     failure_reason_size,
                     "readback failed: %s",
                     modbus_strerror(errno));
            return -1;
        }
        if (read_result != 1) {
            snprintf(failure_reason,
                     failure_reason_size,
                     "readback failed: incomplete Modbus response");
            return -1;
        }
        if (readback[0] != request->register_count) {
            return request_readback_mismatch(failure_reason,
                                             failure_reason_size,
                                             request->register_addr,
                                             request->register_count);
        }
        return 0;
    case 15:
        read_result = modbus_read_bits(ctx,
                                       (int)request->register_addr,
                                       request->register_count,
                                       coil_data);
        if (read_result == -1) {
            snprintf(failure_reason,
                     failure_reason_size,
                     "readback failed: %s",
                     modbus_strerror(errno));
            return -1;
        }
        if (read_result != request->register_count) {
            snprintf(failure_reason,
                     failure_reason_size,
                     "readback failed: incomplete Modbus response");
            return -1;
        }
        for (uint16_t i = 0; i < request->register_count; i++) {
            uint16_t expected = request->data[i] != 0 ? 1 : 0;
            uint16_t actual = coil_data[i] != 0 ? 1 : 0;
            if (actual != expected) {
                return request_readback_mismatch(failure_reason,
                                                 failure_reason_size,
                                                 request->register_addr + i,
                                                 expected);
            }
        }
        return 0;
    case 16:
        read_result = request_modbus_read_registers(ctx,
                                                    (int)request->register_addr,
                                                    request->register_count,
                                                    readback);
        if (read_result == -1) {
            snprintf(failure_reason,
                     failure_reason_size,
                     "readback failed: %s",
                     modbus_strerror(errno));
            return -1;
        }
        if (read_result != request->register_count) {
            snprintf(failure_reason,
                     failure_reason_size,
                     "readback failed: incomplete Modbus response");
            return -1;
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
    default:
        snprintf(failure_reason,
                 failure_reason_size,
                 "readback failed: unsupported function");
        return -1;
    }
}

void *
handle_request(void *arg) {
    modbus_t *ctx = NULL;
    request_t *req = (request_t *)arg;
    int succeeded = 0;
    int transport_locked = 0;
    int serial_lock_fd = -1;
    char failure_reason[128] = "request failed";

    // Worker threads inherit the main unblocked signal mask. Block shutdown
    // signals here so process-directed SIGINT/SIGTERM/SIGHUP are delivered to
    // the main thread, which owns signal handling, log reopen, and shutdown.
    sigset_t blocked_signals;
    sigemptyset(&blocked_signals);
    sigaddset(&blocked_signals, SIGINT);
    sigaddset(&blocked_signals, SIGTERM);
    sigaddset(&blocked_signals, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &blocked_signals, NULL);

    pthread_detach(pthread_self());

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

    if (req->format == 1) {
        unsigned int timeout_ms = (unsigned int)req->timeout * 1000U;
        uint64_t lock_deadline = request_monotonic_ms() + timeout_ms;
        if (request_transport_lock_until(req, timeout_ms) != 0) {
            snprintf(
                failure_reason, sizeof(failure_reason), "%s", "transport busy");
            goto modbus_cleanup;
        }
        transport_locked = 1;

        uint64_t now = request_monotonic_ms();
        unsigned int remaining_ms =
            now >= lock_deadline ? 0U : (unsigned int)(lock_deadline - now);
        if (request_serial_device_lock(req,
                                       remaining_ms,
                                       &serial_lock_fd,
                                       failure_reason,
                                       sizeof(failure_reason)) != 0) {
            goto modbus_cleanup;
        }
        char serial_path[64];
        if (request_serial_device_locked_path(
                serial_lock_fd, serial_path, sizeof(serial_path)) != 0) {
            snprintf(failure_reason,
                     sizeof(failure_reason),
                     "%s",
                     "unable to resolve locked serial device");
            goto modbus_cleanup;
        }
        ctx = request_modbus_new_rtu_path(req, serial_path);
    } else {
        if (req->ip_type == IP_TYPE_HOSTNAME && req->resolved_ip[0] == '\0') {
            snprintf(failure_reason,
                     sizeof(failure_reason),
                     "%s",
                     "unresolved hostname target");
            goto modbus_cleanup;
        }
        const char *target =
            req->resolved_ip[0] != '\0' ? req->resolved_ip : req->ip;
        ctx = modbus_new_tcp_pi(target, req->port);
    }

    if (ctx == NULL) {
        snprintf(failure_reason,
                 sizeof(failure_reason),
                 "%s",
                 modbus_strerror(errno));
        goto modbus_cleanup;
    }

    // libmodbus also uses the response timeout for TCP connect attempts, so
    // configure it before connecting.
    if (modbus_set_response_timeout(ctx, req->timeout, 0) == -1 ||
        modbus_set_slave(ctx, req->slave_id) == -1) {
        snprintf(failure_reason,
                 sizeof(failure_reason),
                 "%s",
                 modbus_strerror(errno));
        goto modbus_cleanup;
    }
    if (modbus_connect(ctx) == -1) {
        snprintf(failure_reason,
                 sizeof(failure_reason),
                 "%s",
                 modbus_strerror(errno));
        goto modbus_cleanup;
    }

    uint8_t coil_data[125];
    int register_addr = (int)req->register_addr;
    int result = -1;
    switch (req->function) {
    case 1:
        result = modbus_read_bits(
            ctx, register_addr, req->register_count, coil_data);
        for (int i = 0; result != -1 && i < req->register_count; i++)
            req->data[i] = coil_data[i];
        break;
    case 2:
        result = modbus_read_input_bits(
            ctx, register_addr, req->register_count, coil_data);
        for (int i = 0; result != -1 && i < req->register_count; i++)
            req->data[i] = coil_data[i];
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
        for (int i = 0; i < req->register_count; i++)
            coil_data[i] = req->data[i] > 0 ? TRUE : FALSE;
        result = request_modbus_write_bits(
            ctx, register_addr, req->register_count, coil_data);
        break;
    case 16:
        result = modbus_write_registers(
            ctx, register_addr, req->register_count, req->data);
        break;
    default:
        snprintf(
            failure_reason, sizeof(failure_reason), "invalid Modbus function");
        goto modbus_cleanup;
    }
    if (result == -1) {
        snprintf(failure_reason,
                 sizeof(failure_reason),
                 "%s",
                 modbus_strerror(errno));
        goto modbus_cleanup;
    }
    int expected_result =
        req->function == 5 || req->function == 6 ? 1 : req->register_count;
    if (result != expected_result) {
        snprintf(failure_reason,
                 sizeof(failure_reason),
                 "incomplete Modbus response");
        goto modbus_cleanup;
    }
    if ((req->flags & REQUEST_FLAG_VERIFY) != 0 &&
        request_verify_write(
            ctx, req, coil_data, failure_reason, sizeof(failure_reason)) != 0) {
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
        unsigned int suppressed = 0;
        if (request_allow_internal_failure_log(&suppressed)) {
            if (suppressed > 0) {
                flog(NULL,
                     "internal Modbus request failed (function %hhu, address "
                     "%u, count %hu): %s (%u similar failure(s) suppressed)\n",
                     req->function,
                     req->register_addr + 1,
                     req->register_count,
                     failure_reason,
                     suppressed);
            } else {
                flog(NULL,
                     "internal Modbus request failed (function %hhu, address "
                     "%u, count %hu): %s\n",
                     req->function,
                     req->register_addr + 1,
                     req->register_count,
                     failure_reason);
            }
        }
    }
    // Modbus clean-up
    if (ctx != NULL) {
        modbus_close(ctx);
        modbus_free(ctx);
    }
    if (serial_lock_fd >= 0) {
        request_serial_device_unlock(serial_lock_fd);
    }
    if (transport_locked) {
        request_transport_unlock(req);
    }

    automation_queue_modbus_result(req, succeeded, failure_reason);

    free(req);

    request_thread_release();

    pthread_exit(NULL);
}
