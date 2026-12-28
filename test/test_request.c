#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <CUnit/Basic.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "../src/automation.h"
#include "../src/log.h"
#include "../src/mqtt_client.h"
#include "../src/request.h"

FILE *logfile = NULL;

void
flog(FILE *stream, const char *format, ...) {
    (void)stream;
    (void)format;
}

static pthread_mutex_t modbus_result_mutex = PTHREAD_MUTEX_INITIALIZER;
static int modbus_result_recorded = 0;
static int modbus_result_succeeded = 0;
static int modbus_result_first_value = 0;
static char modbus_result_reason[128] = {0};

void
automation_queue_modbus_result(const request_t *request,
                               int succeeded,
                               const char *reason) {
    pthread_mutex_lock(&modbus_result_mutex);
    modbus_result_recorded = 1;
    modbus_result_succeeded = succeeded;
    modbus_result_first_value =
        request != NULL && request->register_count > 0 ? request->data[0] : 0;
    if (reason != NULL) {
        snprintf(
            modbus_result_reason, sizeof(modbus_result_reason), "%s", reason);
    } else {
        modbus_result_reason[0] = '\0';
    }
    pthread_mutex_unlock(&modbus_result_mutex);
}

void
mqtt_reply_state(struct mosquitto *mosq,
                 const char *topic,
                 unsigned long long int cookie,
                 const char *state,
                 int qos,
                 bool retain) {
    (void)mosq;
    (void)topic;
    (void)cookie;
    (void)state;
    (void)qos;
    (void)retain;
}

static request_t
make_valid_request(void) {
    request_t request;
    memset(&request, 0, sizeof(request));
    request.timeout = 5;
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;
    return request;
}

static long long
monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return -1;
    }
    return (long long)now.tv_sec * 1000LL + now.tv_nsec / 1000000L;
}

void
test_request_validate_timeout_and_slave(void) {
    request_t request = make_valid_request();
    CU_ASSERT_EQUAL(request_validate_modbus(NULL, 1), -1);
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), 0);
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 0), 0);

    const struct {
        uint16_t value;
        int expected;
    } timeout_cases[] = {{0, -1}, {1, 0}, {999, 0}, {1000, -1}};
    for (size_t i = 0; i < sizeof(timeout_cases) / sizeof(timeout_cases[0]);
         i++) {
        request = make_valid_request();
        request.timeout = timeout_cases[i].value;
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 1),
                        timeout_cases[i].expected);
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 0),
                        timeout_cases[i].expected);
    }

    const struct {
        uint8_t value;
        int expected;
    } slave_cases[] = {{0, -1}, {1, 0}, {247, 0}, {248, -1}, {255, -1}};
    for (size_t i = 0; i < sizeof(slave_cases) / sizeof(slave_cases[0]); i++) {
        request = make_valid_request();
        request.slave_id = slave_cases[i].value;
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 1),
                        slave_cases[i].expected);
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 0),
                        slave_cases[i].expected);
    }
}

void
test_request_validate_function_whitelist(void) {
    const uint8_t valid_functions[] = {1, 2, 3, 4, 5, 6, 15, 16};
    for (size_t i = 0; i < sizeof(valid_functions) / sizeof(valid_functions[0]);
         i++) {
        request_t request = make_valid_request();
        request.function = valid_functions[i];
        request.register_count = 1;
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), 0);
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 0), 0);
    }

    const uint8_t invalid_functions[] = {
        0, 7, 8, 9, 10, 11, 12, 13, 14, 17, 127, 255};
    for (size_t i = 0;
         i < sizeof(invalid_functions) / sizeof(invalid_functions[0]);
         i++) {
        request_t request = make_valid_request();
        request.function = invalid_functions[i];
        request.register_count = 1;
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), -1);
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 0), -1);
    }
}

void
test_request_validate_counts(void) {
    const struct {
        uint16_t value;
        int expected;
    } read_cases[] = {{0, -1}, {1, 0}, {125, 0}, {126, -1}};

    for (uint8_t function = 1; function <= 4; function++) {
        for (size_t i = 0; i < sizeof(read_cases) / sizeof(read_cases[0]);
             i++) {
            request_t request = make_valid_request();
            request.function = function;
            request.register_count = read_cases[i].value;
            CU_ASSERT_EQUAL(request_validate_modbus(&request, 1),
                            read_cases[i].expected);
            CU_ASSERT_EQUAL(request_validate_modbus(&request, 0),
                            read_cases[i].expected);
        }
    }

    const struct {
        uint16_t value;
        int expected;
    } write_cases[] = {{0, -1}, {1, 0}, {123, 0}, {124, -1}};

    const uint8_t write_functions[] = {15, 16};
    for (size_t f = 0; f < sizeof(write_functions); f++) {
        for (size_t i = 0; i < sizeof(write_cases) / sizeof(write_cases[0]);
             i++) {
            request_t request = make_valid_request();
            request.function = write_functions[f];
            request.register_count = write_cases[i].value;
            CU_ASSERT_EQUAL(request_validate_modbus(&request, 1),
                            write_cases[i].expected);
            CU_ASSERT_EQUAL(request_validate_modbus(&request, 0),
                            write_cases[i].expected);
        }
    }

    // Function 5 treats the count as the coil value: 0 and 1 are valid.
    const struct {
        uint16_t value;
        int expected;
    } coil_write_cases[] = {{0, 0}, {1, 0}, {2, -1}};
    for (size_t i = 0;
         i < sizeof(coil_write_cases) / sizeof(coil_write_cases[0]);
         i++) {
        request_t request = make_valid_request();
        request.function = 5;
        request.register_count = coil_write_cases[i].value;
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 1),
                        coil_write_cases[i].expected);
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 0),
                        coil_write_cases[i].expected);
    }
}

void
test_request_validate_address_bounds(void) {
    const struct {
        uint32_t address;
        int one_based_expected;
        int zero_based_expected;
    } address_cases[] = {
        {0, -1, 0}, {1, 0, 0}, {65535, 0, 0}, {65536, 0, -1}, {65537, -1, -1}};

    for (size_t i = 0; i < sizeof(address_cases) / sizeof(address_cases[0]);
         i++) {
        request_t request = make_valid_request();
        request.function = 3;
        request.register_count = 1;
        request.register_addr = address_cases[i].address;
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 1),
                        address_cases[i].one_based_expected);
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 0),
                        address_cases[i].zero_based_expected);
    }

    // Last-address span checks for reads.
    struct {
        uint32_t address;
        uint16_t count;
        int one_based_expected;
        int zero_based_expected;
    } span_cases[] = {
        {1, 125, 0, 0},
        {65535, 2, 0, -1},
        {65536, 1, 0, -1},
        {65536, 2, -1, -1},
        {65534, 2, 0, 0},
        {65534, 3, 0, -1},
    };
    for (size_t i = 0; i < sizeof(span_cases) / sizeof(span_cases[0]); i++) {
        request_t request = make_valid_request();
        request.function = 3;
        request.register_addr = span_cases[i].address;
        request.register_count = span_cases[i].count;
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 1),
                        span_cases[i].one_based_expected);
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 0),
                        span_cases[i].zero_based_expected);
    }

    // Multi-register writes validate the end of the written span as well.
    request_t request = make_valid_request();
    request.function = 16;
    request.register_addr = 65535;
    request.register_count = 2;
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.register_addr = 65536;
    request.register_count = 2;
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), -1);
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 0), -1);
}

void
test_join_regs_str_formatting(void) {
    uint16_t data[] = {1, 2, 65535};

    char *joined = join_regs_str(3, data, " ");
    CU_ASSERT_PTR_NOT_NULL_FATAL(joined);
    CU_ASSERT_STRING_EQUAL(joined, "1 2 65535");
    free(joined);

    joined = join_regs_str(3, data, ",");
    CU_ASSERT_PTR_NOT_NULL_FATAL(joined);
    CU_ASSERT_STRING_EQUAL(joined, "1,2,65535");
    free(joined);

    joined = join_regs_str(3, data, ", ");
    CU_ASSERT_PTR_NOT_NULL_FATAL(joined);
    CU_ASSERT_STRING_EQUAL(joined, "1, 2, 65535");
    free(joined);

    joined = join_regs_str(3, data, "");
    CU_ASSERT_PTR_NOT_NULL_FATAL(joined);
    CU_ASSERT_STRING_EQUAL(joined, "1265535");
    free(joined);

    uint16_t single[] = {42};
    joined = join_regs_str(1, single, " ");
    CU_ASSERT_PTR_NOT_NULL_FATAL(joined);
    CU_ASSERT_STRING_EQUAL(joined, "42");
    free(joined);

    uint16_t bounds[] = {0, 65535};
    joined = join_regs_str(2, bounds, " ");
    CU_ASSERT_PTR_NOT_NULL_FATAL(joined);
    CU_ASSERT_STRING_EQUAL(joined, "0 65535");
    free(joined);
}

void
test_join_regs_str_large(void) {
    enum { LARGE_COUNT = 125 };
    uint16_t data[LARGE_COUNT];
    char expected[LARGE_COUNT * 6 + 1];
    size_t offset = 0;

    for (size_t i = 0; i < LARGE_COUNT; i++) {
        data[i] = (uint16_t)(i * 500U + 1U);
        int written = snprintf(expected + offset,
                               sizeof(expected) - offset,
                               "%s%u",
                               i == 0 ? "" : ",",
                               (unsigned int)data[i]);
        CU_ASSERT_TRUE(written > 0 &&
                       (size_t)written < sizeof(expected) - offset);
        if (written <= 0 || (size_t)written >= sizeof(expected) - offset) {
            return;
        }
        offset += (size_t)written;
    }

    char *joined = join_regs_str(LARGE_COUNT, data, ",");
    CU_ASSERT_PTR_NOT_NULL_FATAL(joined);
    CU_ASSERT_STRING_EQUAL(joined, expected);
    free(joined);
}

void
test_join_regs_str_empty_and_null(void) {
    uint16_t data[] = {1, 2};

    CU_ASSERT_PTR_NULL(join_regs_str(0, data, " "));
    CU_ASSERT_PTR_NULL(join_regs_str(2, NULL, " "));
    CU_ASSERT_PTR_NULL(join_regs_str(2, data, NULL));
    CU_ASSERT_PTR_NULL(join_regs_str(0, NULL, NULL));
}

void
test_join_regs_str_overflow(void) {
    uint16_t data[] = {1, 2};

    CU_ASSERT_PTR_NULL(join_regs_str(SIZE_MAX, data, " "));
    CU_ASSERT_PTR_NULL(join_regs_str((SIZE_MAX - 1U) / 5U + 1U, data, " "));
    // Allowed multiplication size but separator expansion overflows.
    CU_ASSERT_PTR_NULL(join_regs_str((SIZE_MAX - 1U) / 5U, data, " "));
    // Exceeds the 16 MiB joined-output limit.
    CU_ASSERT_PTR_NULL(
        join_regs_str((16U * 1024U * 1024U) / 5U + 1U, data, " "));
}

struct transport_lock_release {
    const request_t *request;
    unsigned int delay_ms;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    int acquired;
};

static void *
release_transport_lock_thread(void *arg) {
    struct transport_lock_release *release =
        (struct transport_lock_release *)arg;
    request_transport_lock(release->request);

    pthread_mutex_lock(&release->mutex);
    release->acquired = 1;
    pthread_cond_signal(&release->cond);
    pthread_mutex_unlock(&release->mutex);

    struct timespec delay = {(time_t)(release->delay_ms / 1000U),
                             (long)(release->delay_ms % 1000U) * 1000000L};
    while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
    }
    request_transport_unlock(release->request);
    return NULL;
}

void
test_request_transport_lock_non_rtu(void) {
    request_t request;
    memset(&request, 0, sizeof(request));
    strncpy(request.serial_device,
            "/dev/openmmg-test-non-rtu",
            sizeof(request.serial_device) - 1);
    request.format = 0;

    CU_ASSERT_EQUAL(request_transport_lock_until(NULL, 1000), 0);
    CU_ASSERT_EQUAL(request_transport_lock_until(&request, 0), 0);
    CU_ASSERT_EQUAL(request_transport_lock_until(&request, 1000), 0);
    request_transport_lock(&request);
    request_transport_unlock(&request);
}

void
test_request_transport_lock_contention_and_timeout(void) {
    request_t first;
    request_t second;
    memset(&first, 0, sizeof(first));
    memset(&second, 0, sizeof(second));
    first.format = 1;
    second.format = 1;
    strncpy(first.serial_device,
            "/dev/openmmg-test-contention",
            sizeof(first.serial_device) - 1);
    strncpy(second.serial_device,
            first.serial_device,
            sizeof(second.serial_device) - 1);

    request_transport_lock(&first);

    // Zero timeout is a non-blocking try-lock and must fail while held.
    CU_ASSERT_EQUAL(request_transport_lock_until(&second, 0), -1);

    long long start = monotonic_ms();
    int timed_result = request_transport_lock_until(&second, 20);
    long long elapsed = monotonic_ms() - start;
    CU_ASSERT_EQUAL(timed_result, -1);
    CU_ASSERT_TRUE(elapsed >= 10);
    CU_ASSERT_TRUE(elapsed < 2000);

    request_transport_unlock(&first);
    CU_ASSERT_EQUAL(request_transport_lock_until(&second, 0), 0);
    request_transport_unlock(&second);
}

void
test_request_transport_lock_canonical_identity(void) {
    char target_path[] = "/tmp/openmmg-lock-target-XXXXXX";
    int target_fd = mkstemp(target_path);
    CU_ASSERT_NOT_EQUAL_FATAL(target_fd, -1);
    close(target_fd);

    char alias_path[sizeof(target_path) + 8];
    int written =
        snprintf(alias_path, sizeof(alias_path), "%s.alias", target_path);
    CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(alias_path));
    CU_ASSERT_EQUAL(symlink(target_path, alias_path), 0);

    request_t target;
    request_t alias;
    memset(&target, 0, sizeof(target));
    memset(&alias, 0, sizeof(alias));
    target.format = 1;
    alias.format = 1;
    strncpy(
        target.serial_device, target_path, sizeof(target.serial_device) - 1);
    strncpy(alias.serial_device, alias_path, sizeof(alias.serial_device) - 1);

    request_transport_lock(&target);
    CU_ASSERT_EQUAL(request_transport_lock_until(&alias, 0), -1);
    request_transport_unlock(&target);

    CU_ASSERT_EQUAL(request_transport_lock_until(&alias, 100), 0);
    CU_ASSERT_EQUAL(request_transport_lock_until(&target, 0), -1);
    request_transport_unlock(&alias);

    unlink(alias_path);
    unlink(target_path);
}

void
test_request_transport_lock_symlink_retarget_unlock(void) {
    char target_a[] = "/tmp/openmmg-lock-retarget-a-XXXXXX";
    int fd_a = mkstemp(target_a);
    CU_ASSERT_NOT_EQUAL_FATAL(fd_a, -1);
    close(fd_a);

    char alias_path[sizeof(target_a) + 16];
    int written =
        snprintf(alias_path, sizeof(alias_path), "%s.alias", target_a);
    CU_ASSERT_TRUE_FATAL(written > 0 && (size_t)written < sizeof(alias_path));
    CU_ASSERT_EQUAL_FATAL(symlink(target_a, alias_path), 0);

    request_t alias;
    request_t target;
    memset(&alias, 0, sizeof(alias));
    memset(&target, 0, sizeof(target));
    alias.format = 1;
    target.format = 1;
    strncpy(alias.serial_device, alias_path, sizeof(alias.serial_device) - 1);
    strncpy(target.serial_device, target_a, sizeof(target.serial_device) - 1);

    CU_ASSERT_EQUAL_FATAL(request_transport_lock_until(&alias, 0), 0);

    // Pick a second file whose lock hash maps to a different mutex; holding it
    // briefly proves the mutex is distinct from the one held by alias.
    char target_b[sizeof(target_a) + 16] = {0};
    int fd_b = -1;
    request_t other;
    memset(&other, 0, sizeof(other));
    other.format = 1;
    for (unsigned int attempt = 0; attempt < 64; attempt++) {
        char candidate[sizeof(target_a) + 32];
        written =
            snprintf(candidate, sizeof(candidate), "%s.b%u", target_a, attempt);
        if (written <= 0 || (size_t)written >= sizeof(candidate)) {
            continue;
        }
        int candidate_fd =
            open(candidate, O_CREAT | O_RDWR | O_EXCL | O_CLOEXEC, 0600);
        if (candidate_fd < 0) {
            continue;
        }
        memset(&other, 0, sizeof(other));
        other.format = 1;
        strncpy(
            other.serial_device, candidate, sizeof(other.serial_device) - 1);
        if (request_transport_lock_until(&other, 0) == 0) {
            request_transport_unlock(&other);
            fd_b = candidate_fd;
            strncpy(target_b, candidate, sizeof(target_b) - 1);
            break;
        }
        close(candidate_fd);
        unlink(candidate);
    }
    CU_ASSERT_TRUE_FATAL(fd_b >= 0);
    CU_ASSERT_TRUE_FATAL(target_b[0] != '\0');

    // Retarget the symlink while the lock is held; unlock must release the
    // original mutex recorded at acquisition time.
    CU_ASSERT_EQUAL_FATAL(unlink(alias_path), 0);
    CU_ASSERT_EQUAL_FATAL(symlink(target_b, alias_path), 0);
    request_transport_unlock(&alias);

    request_t target_b_request;
    memset(&target_b_request, 0, sizeof(target_b_request));
    target_b_request.format = 1;
    strncpy(target_b_request.serial_device,
            target_b,
            sizeof(target_b_request.serial_device) - 1);

    CU_ASSERT_EQUAL(request_transport_lock_until(&target, 0), 0);
    request_transport_unlock(&target);
    CU_ASSERT_EQUAL(request_transport_lock_until(&target_b_request, 0), 0);

    // A second unlock on the already-unlocked request (now pointing at B via
    // the retargeted symlink) must not release B's mutex.
    request_transport_unlock(&alias);
    request_t probe;
    memset(&probe, 0, sizeof(probe));
    probe.format = 1;
    strncpy(probe.serial_device, target_b, sizeof(probe.serial_device) - 1);
    CU_ASSERT_EQUAL(request_transport_lock_until(&probe, 0), -1);
    request_transport_unlock(&target_b_request);
    CU_ASSERT_EQUAL(request_transport_lock_until(&probe, 0), 0);
    request_transport_unlock(&probe);

    close(fd_b);
    unlink(alias_path);
    unlink(target_b);
    unlink(target_a);
}

static unsigned long
test_transport_lock_hash(const char *text) {
    unsigned long hash = 5381;
    for (const unsigned char *cursor = (const unsigned char *)text; *cursor;
         cursor++) {
        hash = ((hash << 5) + hash) + *cursor;
    }
    return hash % 32;
}

void
test_request_transport_lock_symlink_removal_unlock(void) {
    char target_path[] = "/tmp/openmmg-lock-remove-XXXXXX";
    int target_fd = mkstemp(target_path);
    CU_ASSERT_NOT_EQUAL_FATAL(target_fd, -1);
    close(target_fd);

    char resolved[PATH_MAX];
    CU_ASSERT_PTR_NOT_NULL_FATAL(realpath(target_path, resolved));
    unsigned long target_index = test_transport_lock_hash(resolved);

    char alias_path[sizeof(target_path) + 32] = {0};
    for (unsigned int attempt = 0; attempt < 256; attempt++) {
        char candidate[sizeof(alias_path)];
        int written = snprintf(
            candidate, sizeof(candidate), "%s.alias%u", target_path, attempt);
        if (written <= 0 || (size_t)written >= sizeof(candidate)) {
            continue;
        }
        if (test_transport_lock_hash(candidate) == target_index) {
            continue;
        }
        if (symlink(target_path, candidate) != 0) {
            continue;
        }
        strncpy(alias_path, candidate, sizeof(alias_path) - 1);
        break;
    }
    CU_ASSERT_TRUE_FATAL(alias_path[0] != '\0');

    request_t alias;
    request_t target;
    memset(&alias, 0, sizeof(alias));
    memset(&target, 0, sizeof(target));
    alias.format = 1;
    target.format = 1;
    strncpy(alias.serial_device, alias_path, sizeof(alias.serial_device) - 1);
    strncpy(
        target.serial_device, target_path, sizeof(target.serial_device) - 1);

    CU_ASSERT_EQUAL_FATAL(request_transport_lock_until(&alias, 0), 0);
    // Remove the symlink while held; unlock must still release the original
    // mutex instead of falling back to the now-raw path hash.
    CU_ASSERT_EQUAL_FATAL(unlink(alias_path), 0);
    request_transport_unlock(&alias);

    CU_ASSERT_EQUAL(request_transport_lock_until(&target, 0), 0);
    request_t fresh;
    memset(&fresh, 0, sizeof(fresh));
    fresh.format = 1;
    strncpy(fresh.serial_device, target_path, sizeof(fresh.serial_device) - 1);
    request_transport_unlock(&fresh);
    request_t probe;
    memset(&probe, 0, sizeof(probe));
    probe.format = 1;
    strncpy(probe.serial_device, target_path, sizeof(probe.serial_device) - 1);
    CU_ASSERT_EQUAL(request_transport_lock_until(&probe, 0), -1);
    request_transport_unlock(&target);
    CU_ASSERT_EQUAL(request_transport_lock_until(&probe, 0), 0);
    request_transport_unlock(&probe);

    unlink(target_path);
}

void
test_request_serial_device_lock_helper(void) {
    char path[] = "/tmp/openmmg-serial-lock-XXXXXX";
    int create_fd = mkstemp(path);
    CU_ASSERT_NOT_EQUAL_FATAL(create_fd, -1);
    close(create_fd);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 1;
    strncpy(request.serial_device, path, sizeof(request.serial_device) - 1);

    int external_fd = open(path, O_RDWR | O_CLOEXEC);
    CU_ASSERT_NOT_EQUAL_FATAL(external_fd, -1);
    CU_ASSERT_EQUAL_FATAL(flock(external_fd, LOCK_EX | LOCK_NB), 0);

    int locked_fd = -2;
    char reason[128] = {0};
    long long started = monotonic_ms();
    CU_ASSERT_EQUAL(request_serial_device_lock(
                        &request, 20, &locked_fd, reason, sizeof(reason)),
                    -1);
    long long elapsed = monotonic_ms() - started;
    CU_ASSERT_EQUAL(locked_fd, -1);
    CU_ASSERT_STRING_EQUAL(reason, "transport busy");
    CU_ASSERT_TRUE(elapsed >= 10);
    CU_ASSERT_TRUE(elapsed < 2000);

    CU_ASSERT_EQUAL(flock(external_fd, LOCK_UN), 0);
    close(external_fd);

    memset(reason, 0, sizeof(reason));
    locked_fd = -1;
    CU_ASSERT_EQUAL(request_serial_device_lock(
                        &request, 100, &locked_fd, reason, sizeof(reason)),
                    0);
    CU_ASSERT_TRUE_FATAL(locked_fd >= 0);

    int probe_fd = open(path, O_RDWR | O_CLOEXEC);
    CU_ASSERT_NOT_EQUAL_FATAL(probe_fd, -1);
    CU_ASSERT_EQUAL(flock(probe_fd, LOCK_EX | LOCK_NB), -1);
    CU_ASSERT_TRUE(errno == EWOULDBLOCK || errno == EAGAIN);
    close(probe_fd);

    request_serial_device_unlock(locked_fd);
    request_serial_device_unlock(-1);

    probe_fd = open(path, O_RDWR | O_CLOEXEC);
    CU_ASSERT_NOT_EQUAL_FATAL(probe_fd, -1);
    CU_ASSERT_EQUAL(flock(probe_fd, LOCK_EX | LOCK_NB), 0);
    CU_ASSERT_EQUAL(flock(probe_fd, LOCK_UN), 0);
    close(probe_fd);

    request_t missing;
    memset(&missing, 0, sizeof(missing));
    missing.format = 1;
    strncpy(missing.serial_device,
            "/tmp/openmmg-serial-lock-missing-path",
            sizeof(missing.serial_device) - 1);
    locked_fd = 42;
    reason[0] = '\0';
    CU_ASSERT_EQUAL(request_serial_device_lock(
                        &missing, 10, &locked_fd, reason, sizeof(reason)),
                    -1);
    CU_ASSERT_EQUAL(locked_fd, -1);
    CU_ASSERT_TRUE(reason[0] != '\0');

    unlink(path);
}

void
test_request_transport_lock_waits_for_release(void) {
    request_t first;
    request_t second;
    memset(&first, 0, sizeof(first));
    memset(&second, 0, sizeof(second));
    first.format = 1;
    second.format = 1;
    strncpy(first.serial_device,
            "/dev/openmmg-test-release",
            sizeof(first.serial_device) - 1);
    strncpy(second.serial_device,
            first.serial_device,
            sizeof(second.serial_device) - 1);

    struct transport_lock_release release;
    memset(&release, 0, sizeof(release));
    release.request = &first;
    release.delay_ms = 40;
    CU_ASSERT_EQUAL_FATAL(pthread_mutex_init(&release.mutex, NULL), 0);
    CU_ASSERT_EQUAL_FATAL(pthread_cond_init(&release.cond, NULL), 0);
    pthread_t thread;
    int create_result =
        pthread_create(&thread, NULL, release_transport_lock_thread, &release);
    CU_ASSERT_EQUAL(create_result, 0);
    if (create_result != 0) {
        pthread_cond_destroy(&release.cond);
        pthread_mutex_destroy(&release.mutex);
        return;
    }

    pthread_mutex_lock(&release.mutex);
    while (!release.acquired) {
        pthread_cond_wait(&release.cond, &release.mutex);
    }
    pthread_mutex_unlock(&release.mutex);

    int lock_result = request_transport_lock_until(&second, 2000);
    int join_result = pthread_join(thread, NULL);
    CU_ASSERT_EQUAL(join_result, 0);
    CU_ASSERT_EQUAL(lock_result, 0);
    if (lock_result == 0) {
        request_transport_unlock(&second);
    }
    pthread_cond_destroy(&release.cond);
    pthread_mutex_destroy(&release.mutex);
}

static void *
release_request_slot_thread(void *arg) {
    (void)arg;
    struct timespec delay = {0, 20000000L};
    while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
    }
    request_thread_release();
    return NULL;
}

void
test_request_reserve_and_wait(void) {
    CU_ASSERT_FALSE(request_is_shutting_down());
    CU_ASSERT_EQUAL(request_wait_for_completion(0), 0);
    CU_ASSERT_EQUAL(request_wait_for_completion(20), 0);
    CU_ASSERT_EQUAL(request_submit_internal(NULL), -1);

    CU_ASSERT_EQUAL(request_thread_reserve(), 1);
    CU_ASSERT_EQUAL(request_wait_for_completion(0), -1);
    CU_ASSERT_EQUAL(request_wait_for_completion(20), -1);
    request_thread_release();
    CU_ASSERT_EQUAL(request_wait_for_completion(0), 0);

    // Releasing with no active requests is a safe no-op.
    request_thread_release();
    CU_ASSERT_EQUAL(request_wait_for_completion(0), 0);

    CU_ASSERT_EQUAL(request_thread_reserve(), 1);
    pthread_t thread;
    int create_result =
        pthread_create(&thread, NULL, release_request_slot_thread, NULL);
    CU_ASSERT_EQUAL(create_result, 0);
    if (create_result != 0) {
        request_thread_release();
        return;
    }
    int wait_result = request_wait_for_completion(2000);
    int join_result = pthread_join(thread, NULL);
    CU_ASSERT_EQUAL(join_result, 0);
    CU_ASSERT_EQUAL(wait_result, 0);
    CU_ASSERT_EQUAL(request_wait_for_completion(0), 0);
}

void
test_request_inflight_limit(void) {
    request_set_inflight_limit(1);
    CU_ASSERT_EQUAL(request_thread_reserve(), 1);
    CU_ASSERT_EQUAL(request_thread_reserve(), 0);
    request_thread_release();
    request_set_inflight_limit(DEFAULT_MAX_INFLIGHT_REQUESTS);
    CU_ASSERT_EQUAL(request_wait_for_completion(0), 0);
    CU_ASSERT_EQUAL(request_thread_reserve(), 1);
    request_thread_release();
    CU_ASSERT_EQUAL(request_wait_for_completion(0), 0);
}

void
test_request_shutdown_rejects_new_work(void) {
    CU_ASSERT_FALSE(request_is_shutting_down());
    request_begin_shutdown();
    CU_ASSERT_TRUE(request_is_shutting_down());
    CU_ASSERT_EQUAL(request_thread_reserve(), 0);

    request_t request = make_valid_request();
    CU_ASSERT_EQUAL(request_submit_internal(&request), -1);
    CU_ASSERT_EQUAL(request_submit_internal(NULL), -1);
    CU_ASSERT_EQUAL(request_wait_for_completion(0), 0);
}

struct modbus_test_server {
    int listener_fd;
    int saw_connection;
    int served_request;
};

static void *
modbus_test_server_thread(void *arg) {
    struct modbus_test_server *server = (struct modbus_test_server *)arg;
    struct pollfd poll_fd = {.fd = server->listener_fd, .events = POLLIN};
    if (poll(&poll_fd, 1, 2000) <= 0) {
        return NULL;
    }

    int client_fd = accept(server->listener_fd, NULL, NULL);
    if (client_fd < 0) {
        return NULL;
    }
    server->saw_connection = 1;

    unsigned char request[260];
    ssize_t received = 0;
    struct pollfd client_poll = {.fd = client_fd, .events = POLLIN};
    if (poll(&client_poll, 1, 2000) > 0) {
        received = recv(client_fd, request, sizeof(request), 0);
    }
    if (received >= 12) {
        unsigned char response[11];
        response[0] = request[0];
        response[1] = request[1];
        response[2] = 0;
        response[3] = 0;
        response[4] = 0;
        response[5] = 5;
        response[6] = request[6];
        response[7] = 3;
        response[8] = 2;
        response[9] = 0x12;
        response[10] = 0x34;
        if (send(client_fd, response, sizeof(response), MSG_NOSIGNAL) ==
            (ssize_t)sizeof(response)) {
            server->served_request = 1;
        }
    }
    close(client_fd);
    return NULL;
}

void
test_request_serial_device_lock_pinned_path(void) {
    char target_a[] = "/tmp/openmmg-lock-pin-a-XXXXXX";
    int fd_a = mkstemp(target_a);
    CU_ASSERT_NOT_EQUAL_FATAL(fd_a, -1);
    close(fd_a);

    char target_b[] = "/tmp/openmmg-lock-pin-b-XXXXXX";
    int fd_b = mkstemp(target_b);
    CU_ASSERT_NOT_EQUAL_FATAL(fd_b, -1);
    close(fd_b);

    char alias_path[sizeof(target_a) + 16];
    int written =
        snprintf(alias_path, sizeof(alias_path), "%s.alias", target_a);
    CU_ASSERT_TRUE_FATAL(written > 0 && (size_t)written < sizeof(alias_path));
    CU_ASSERT_EQUAL_FATAL(symlink(target_a, alias_path), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 1;
    strncpy(
        request.serial_device, alias_path, sizeof(request.serial_device) - 1);

    int locked_fd = -1;
    char reason[128] = {0};
    CU_ASSERT_EQUAL(request_serial_device_lock(
                        &request, 100, &locked_fd, reason, sizeof(reason)),
                    0);
    CU_ASSERT_TRUE_FATAL(locked_fd >= 0);

    int flags = fcntl(locked_fd, F_GETFL);
    CU_ASSERT_TRUE(flags >= 0);
    CU_ASSERT_TRUE((flags & O_NONBLOCK) != 0);

    // Retarget the alias after the lock was acquired. The pinned path must
    // still resolve to the originally locked inode (A), not the new target.
    CU_ASSERT_EQUAL_FATAL(unlink(alias_path), 0);
    CU_ASSERT_EQUAL_FATAL(symlink(target_b, alias_path), 0);

    char pinned_path[64] = {0};
    CU_ASSERT_EQUAL(request_serial_device_locked_path(
                        locked_fd, pinned_path, sizeof(pinned_path)),
                    0);
    CU_ASSERT_TRUE(strncmp(pinned_path, "/proc/self/fd/", 14) == 0);

    struct stat locked_stat;
    struct stat pinned_stat;
    CU_ASSERT_EQUAL(fstat(locked_fd, &locked_stat), 0);
    CU_ASSERT_EQUAL(stat(pinned_path, &pinned_stat), 0);
    CU_ASSERT_EQUAL(locked_stat.st_dev, pinned_stat.st_dev);
    CU_ASSERT_EQUAL(locked_stat.st_ino, pinned_stat.st_ino);

    int pinned_fd = open(pinned_path, O_RDWR | O_CLOEXEC);
    CU_ASSERT_NOT_EQUAL_FATAL(pinned_fd, -1);
    struct stat opened_stat;
    CU_ASSERT_EQUAL(fstat(pinned_fd, &opened_stat), 0);
    CU_ASSERT_EQUAL(opened_stat.st_dev, locked_stat.st_dev);
    CU_ASSERT_EQUAL(opened_stat.st_ino, locked_stat.st_ino);
    close(pinned_fd);

    int probe_a = open(target_a, O_RDWR | O_CLOEXEC);
    CU_ASSERT_NOT_EQUAL_FATAL(probe_a, -1);
    CU_ASSERT_EQUAL(flock(probe_a, LOCK_EX | LOCK_NB), -1);
    CU_ASSERT_TRUE(errno == EWOULDBLOCK || errno == EAGAIN);
    close(probe_a);

    int probe_b = open(target_b, O_RDWR | O_CLOEXEC);
    CU_ASSERT_NOT_EQUAL_FATAL(probe_b, -1);
    CU_ASSERT_EQUAL(flock(probe_b, LOCK_EX | LOCK_NB), 0);
    CU_ASSERT_EQUAL(flock(probe_b, LOCK_UN), 0);
    close(probe_b);

    request_serial_device_unlock(locked_fd);
    CU_ASSERT_EQUAL(request_serial_device_locked_path(-1, pinned_path, 1), -1);
    CU_ASSERT_EQUAL(request_serial_device_locked_path(locked_fd, NULL, 0), -1);

    unlink(alias_path);
    unlink(target_b);
    unlink(target_a);
}

void
test_handle_request_hostname_requires_resolved_ip(void) {
    request_t *request = calloc(1, sizeof(*request));
    CU_ASSERT_PTR_NOT_NULL_FATAL(request);
    request->format = 0;
    request->ip_type = IP_TYPE_HOSTNAME;
    strncpy(request->ip, "unresolved-target.invalid", sizeof(request->ip) - 1);
    strncpy(request->port, "1502", sizeof(request->port) - 1);
    request->timeout = 2;
    request->slave_id = 1;
    request->function = 3;
    request->register_addr = 0;
    request->register_count = 1;

    pthread_mutex_lock(&modbus_result_mutex);
    modbus_result_recorded = 0;
    modbus_result_succeeded = 0;
    modbus_result_first_value = 0;
    modbus_result_reason[0] = '\0';
    pthread_mutex_unlock(&modbus_result_mutex);

    int submit_result = request_submit_internal(request);
    CU_ASSERT_EQUAL(submit_result, 0);
    if (submit_result != 0) {
        free(request);
        return;
    }
    CU_ASSERT_EQUAL(request_wait_for_completion(3000), 0);

    pthread_mutex_lock(&modbus_result_mutex);
    CU_ASSERT_EQUAL(modbus_result_recorded, 1);
    CU_ASSERT_EQUAL(modbus_result_succeeded, 0);
    CU_ASSERT_STRING_EQUAL(modbus_result_reason, "unresolved hostname target");
    pthread_mutex_unlock(&modbus_result_mutex);
}

void
test_handle_request_uses_resolved_ip(void) {
    int listener_fd = socket(AF_INET, SOCK_STREAM, 0);
    CU_ASSERT_NOT_EQUAL_FATAL(listener_fd, -1);

    int reuse = 1;
    setsockopt(listener_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    CU_ASSERT_EQUAL_FATAL(
        bind(listener_fd, (struct sockaddr *)&address, sizeof(address)), 0);
    CU_ASSERT_EQUAL_FATAL(listen(listener_fd, 1), 0);

    socklen_t address_len = sizeof(address);
    CU_ASSERT_EQUAL_FATAL(
        getsockname(listener_fd, (struct sockaddr *)&address, &address_len), 0);

    struct modbus_test_server server;
    memset(&server, 0, sizeof(server));
    server.listener_fd = listener_fd;

    pthread_t thread;
    int create_result =
        pthread_create(&thread, NULL, modbus_test_server_thread, &server);
    CU_ASSERT_EQUAL_FATAL(create_result, 0);

    request_t *request = calloc(1, sizeof(*request));
    CU_ASSERT_PTR_NOT_NULL_FATAL(request);
    request->format = 0;
    request->ip_type = IP_TYPE_HOSTNAME;
    strncpy(request->ip, "pinned-target.invalid", sizeof(request->ip) - 1);
    strncpy(
        request->resolved_ip, "127.0.0.1", sizeof(request->resolved_ip) - 1);
    request->resolved_ip_type = IP_TYPE_IPV4;
    snprintf(request->port,
             sizeof(request->port),
             "%u",
             (unsigned int)ntohs(address.sin_port));
    request->timeout = 2;
    request->slave_id = 1;
    request->function = 3;
    request->register_addr = 0;
    request->register_count = 1;

    pthread_mutex_lock(&modbus_result_mutex);
    modbus_result_recorded = 0;
    modbus_result_succeeded = 0;
    modbus_result_first_value = 0;
    modbus_result_reason[0] = '\0';
    pthread_mutex_unlock(&modbus_result_mutex);

    int submit_result = request_submit_internal(request);
    CU_ASSERT_EQUAL(submit_result, 0);
    if (submit_result != 0) {
        free(request);
    } else {
        CU_ASSERT_EQUAL(request_wait_for_completion(3000), 0);
    }

    pthread_join(thread, NULL);
    close(listener_fd);

    CU_ASSERT_TRUE(server.saw_connection);
    CU_ASSERT_TRUE(server.served_request);

    pthread_mutex_lock(&modbus_result_mutex);
    CU_ASSERT_EQUAL(modbus_result_recorded, 1);
    CU_ASSERT_EQUAL(modbus_result_succeeded, 1);
    CU_ASSERT_EQUAL(modbus_result_first_value, 0x1234);
    pthread_mutex_unlock(&modbus_result_mutex);
}

int
main(void) {
    if (CUE_SUCCESS != CU_initialize_registry()) {
        return CU_get_error();
    }

    CU_pSuite validation = CU_add_suite("Request validation", NULL, NULL);
    CU_add_test(validation,
                "test_request_validate_timeout_and_slave",
                test_request_validate_timeout_and_slave);
    CU_add_test(validation,
                "test_request_validate_function_whitelist",
                test_request_validate_function_whitelist);
    CU_add_test(validation,
                "test_request_validate_counts",
                test_request_validate_counts);
    CU_add_test(validation,
                "test_request_validate_address_bounds",
                test_request_validate_address_bounds);

    CU_pSuite joining = CU_add_suite("Join registers", NULL, NULL);
    CU_add_test(joining,
                "test_join_regs_str_formatting",
                test_join_regs_str_formatting);
    CU_add_test(joining, "test_join_regs_str_large", test_join_regs_str_large);
    CU_add_test(joining,
                "test_join_regs_str_empty_and_null",
                test_join_regs_str_empty_and_null);
    CU_add_test(
        joining, "test_join_regs_str_overflow", test_join_regs_str_overflow);

    CU_pSuite transport = CU_add_suite("Request transport locks", NULL, NULL);
    CU_add_test(transport,
                "test_request_transport_lock_non_rtu",
                test_request_transport_lock_non_rtu);
    CU_add_test(transport,
                "test_request_transport_lock_contention_and_timeout",
                test_request_transport_lock_contention_and_timeout);
    CU_add_test(transport,
                "test_request_transport_lock_canonical_identity",
                test_request_transport_lock_canonical_identity);
    CU_add_test(transport,
                "test_request_transport_lock_symlink_retarget_unlock",
                test_request_transport_lock_symlink_retarget_unlock);
    CU_add_test(transport,
                "test_request_transport_lock_symlink_removal_unlock",
                test_request_transport_lock_symlink_removal_unlock);
    CU_add_test(transport,
                "test_request_serial_device_lock_helper",
                test_request_serial_device_lock_helper);
    CU_add_test(transport,
                "test_request_serial_device_lock_pinned_path",
                test_request_serial_device_lock_pinned_path);
    CU_add_test(transport,
                "test_request_transport_lock_waits_for_release",
                test_request_transport_lock_waits_for_release);

    CU_pSuite lifecycle = CU_add_suite("Request lifecycle", NULL, NULL);
    CU_add_test(lifecycle,
                "test_request_reserve_and_wait",
                test_request_reserve_and_wait);
    CU_add_test(
        lifecycle, "test_request_inflight_limit", test_request_inflight_limit);
    CU_add_test(lifecycle,
                "test_handle_request_uses_resolved_ip",
                test_handle_request_uses_resolved_ip);
    CU_add_test(lifecycle,
                "test_handle_request_hostname_requires_resolved_ip",
                test_handle_request_hostname_requires_resolved_ip);
    CU_add_test(lifecycle,
                "test_request_shutdown_rejects_new_work",
                test_request_shutdown_rejects_new_work);

    CU_basic_set_mode(CU_BRM_VERBOSE);
    CU_basic_run_tests();
    unsigned int failures = CU_get_number_of_failures();
    CU_cleanup_registry();

    return failures == 0 ? 0 : 1;
}
