#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMPDIR="$(mktemp -d -t openmmg-integration-XXXXXX)"

CLEANUP_PIDS=()
SOCAT_LOG="$TMPDIR/socat.log"
SLAVE_LOG="$TMPDIR/rtu_slave.log"
MOSQ_LOG="$TMPDIR/mosquitto.log"
OPENMMG_LOG="$TMPDIR/openmmg.log"
SUB_ERR_LOG="$TMPDIR/mosquitto_sub.err"
BUILD_LOG="$TMPDIR/build.log"
SLAVE_BUILD_LOG="$TMPDIR/rtu_slave_build.log"

cleanup() {
    local pid
    if [[ ${#CLEANUP_PIDS[@]} -gt 0 ]]; then
        for pid in "${CLEANUP_PIDS[@]}"; do
            kill "$pid" >/dev/null 2>&1 || true
        done
        for pid in "${CLEANUP_PIDS[@]}"; do
            kill -KILL "$pid" >/dev/null 2>&1 || true
        done
        wait 2>/dev/null || true
    fi
    rm -rf -- "$TMPDIR"
}
trap cleanup EXIT

dump_logs() {
    local label path
    for entry in \
        "openmmg:$OPENMMG_LOG" \
        "mosquitto:$MOSQ_LOG" \
        "socat:$SOCAT_LOG" \
        "rtu_slave:$SLAVE_LOG"; do
        label="${entry%%:*}"
        path="${entry#*:}"
        echo "----- ${label} log -----"
        if [[ -f "$path" ]]; then
            cat "$path"
        else
            echo "(missing: $path)"
        fi
    done
    if [[ -s "$SUB_ERR_LOG" ]]; then
        echo "----- mosquitto_sub stderr -----"
        cat "$SUB_ERR_LOG"
    fi
}

fail() {
    echo "[ERROR] $*" >&2
    dump_logs
    exit 1
}

resolve_binary() {
    local configured="$1"
    shift
    if [[ -n "$configured" ]]; then
        if [[ -x "$configured" ]]; then
            printf '%s\n' "$configured"
            return 0
        fi
        if command -v "$configured" >/dev/null 2>&1; then
            command -v "$configured"
            return 0
        fi
        fail "Configured binary '$configured' is not executable"
    fi
    local candidate
    for candidate in "$@"; do
        if command -v "$candidate" >/dev/null 2>&1; then
            command -v "$candidate"
            return 0
        fi
        if [[ "$candidate" == /* && -x "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

if ! MOSQUITTO="$(
    resolve_binary "${MOSQUITTO_BIN:-}" mosquitto /usr/sbin/mosquitto \
        /usr/local/sbin/mosquitto 2>/dev/null
)"; then
    fail "Unable to find mosquitto (set MOSQUITTO_BIN)"
fi
if ! MOSQUITTO_PUB="$(
    resolve_binary "${MOSQUITTO_PUB_BIN:-}" mosquitto_pub /usr/bin/mosquitto_pub \
        /usr/local/bin/mosquitto_pub 2>/dev/null
)"; then
    fail "Unable to find mosquitto_pub (set MOSQUITTO_PUB_BIN)"
fi
if ! MOSQUITTO_SUB="$(
    resolve_binary "${MOSQUITTO_SUB_BIN:-}" mosquitto_sub /usr/bin/mosquitto_sub \
        /usr/local/bin/mosquitto_sub 2>/dev/null
)"; then
    fail "Unable to find mosquitto_sub (set MOSQUITTO_SUB_BIN)"
fi
if ! SOCAT="$(
    resolve_binary "${SOCAT_BIN:-}" socat /usr/bin/socat /usr/local/bin/socat \
        2>/dev/null
)"; then
    fail "Unable to find socat (set SOCAT_BIN)"
fi
if ! GCC_BIN="$(
    resolve_binary "${GCC_BIN:-}" gcc /usr/bin/gcc /usr/local/bin/gcc 2>/dev/null
)"; then
    fail "Unable to find gcc (set GCC_BIN)"
fi

choose_free_port() {
    if command -v python3 >/dev/null 2>&1; then
        python3 - <<'PY' 2>/dev/null || true
import socket

sock = socket.socket()
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
    fi
}

if [[ -n "${OPENMMG_TEST_PORT:-}" ]]; then
    PORT="$OPENMMG_TEST_PORT"
elif [[ -n "${MQTT_PORT:-}" ]]; then
    PORT="$MQTT_PORT"
else
    PORT="$(choose_free_port)"
    if [[ -z "$PORT" ]]; then
        PORT=18884
    fi
fi
if ! [[ "$PORT" =~ ^[0-9]+$ ]] || ((PORT < 1 || PORT > 65535)); then
    fail "Invalid broker port '$PORT'"
fi

BINARY="$ROOT_DIR/src/openmmg"
NEEDS_BUILD=0
if [[ ! -x "$BINARY" ]]; then
    NEEDS_BUILD=1
elif [[ -n "$(find "$ROOT_DIR/src" -maxdepth 1 -type f \
    \( -name '*.c' -o -name '*.h' \) -newer "$BINARY" -print -quit)" ]]; then
    NEEDS_BUILD=1
fi
if ((NEEDS_BUILD)); then
    echo "[INFO] Building src/openmmg"
    if ! make -C "$ROOT_DIR/src" >"$BUILD_LOG" 2>&1; then
        echo "----- build log -----" >&2
        cat "$BUILD_LOG" >&2
        fail "Failed to build src/openmmg"
    fi
fi

COOKIE=123456789
SERIAL_ID="integration"
MASTER_DEV="$TMPDIR/tty_master"
MASTER_ALIAS="$TMPDIR/tty_master_alias"
SLAVE_DEV="$TMPDIR/tty_slave"

wait_for_pty_links() {
    local timeout_s="$1"
    local attempts=$((timeout_s * 10))
    local i=0
    while ((i < attempts)); do
        if ! kill -0 "$SOCAT_PID" 2>/dev/null; then
            fail "socat exited before creating the virtual serial ports"
        fi
        if [[ -e "$MASTER_DEV" && -e "$SLAVE_DEV" ]]; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "Timed out waiting for socat to create $MASTER_DEV and $SLAVE_DEV"
}

wait_for_log() {
    local file="$1"
    local pattern="$2"
    local timeout_s="$3"
    local description="$4"
    local pid="${5:-}"
    local attempts=$((timeout_s * 10))
    local i=0
    while ((i < attempts)); do
        if [[ -n "$pid" ]] && ! kill -0 "$pid" 2>/dev/null; then
            fail "$description exited before waiting condition was met"
        fi
        if [[ -f "$file" ]] && grep -qF -- "$pattern" "$file" 2>/dev/null; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "Timed out waiting for $description (pattern '$pattern' in $file)"
}

port_is_open() {
    local port="$1"
    (exec 3<>"/dev/tcp/127.0.0.1/$port") >/dev/null 2>&1
}

wait_for_port_open() {
    local port="$1"
    local timeout_s="$2"
    local pid="${3:-}"
    local attempts=$((timeout_s * 10))
    local i=0
    while ((i < attempts)); do
        if [[ -n "$pid" ]] && ! kill -0 "$pid" 2>/dev/null; then
            fail "broker exited before listening on port $port"
        fi
        if port_is_open "$port"; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "Timed out waiting for broker to listen on port $port"
}

wait_for_port_closed() {
    local port="$1"
    local timeout_s="$2"
    local attempts=$((timeout_s * 10))
    local i=0
    while ((i < attempts)); do
        if ! port_is_open "$port"; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "Timed out waiting for port $port to close"
}

wait_for_process_exit() {
    local pid="$1"
    local timeout_s="$2"
    local description="$3"
    local attempts=$((timeout_s * 10))
    local i=0
    while ((i < attempts)); do
        if ! kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "$description did not exit within ${timeout_s}s"
}

count_simulator_requests() {
    if [[ -f "$SLAVE_LOG" ]]; then
        grep -c '^REQUEST ' "$SLAVE_LOG" 2>/dev/null || true
    else
        echo 0
    fi
}

echo "[INFO] Creating virtual serial link with socat"
"$SOCAT" -d -d PTY,raw,echo=0,link="$MASTER_DEV" PTY,raw,echo=0,link="$SLAVE_DEV" \
    &> "$SOCAT_LOG" &
SOCAT_PID=$!
CLEANUP_PIDS+=("$SOCAT_PID")
wait_for_pty_links 10

# Exercise the serial gateway through a symlink alias to ensure the lock and
# libmodbus use the same locked inode (/proc/self/fd/<fd>) on real PTYs.
ln -s "$MASTER_DEV" "$MASTER_ALIAS"

echo "[INFO] Building RTU slave simulator"
if ! "$GCC_BIN" -o "$TMPDIR/rtu_slave_sim" "$ROOT_DIR/test/rtu_slave_sim.c" \
    -lmodbus >"$SLAVE_BUILD_LOG" 2>&1; then
    echo "----- slave simulator build log -----" >&2
    cat "$SLAVE_BUILD_LOG" >&2
    fail "Failed to build RTU slave simulator"
fi

echo "[INFO] Building timed transport lock test"
cat > "$TMPDIR/transport_lock_test.c" <<'EOF'
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "automation.h"
#include "log.h"
#include "mqtt_client.h"
#include "request.h"

FILE *logfile = NULL;

void
flog(FILE *stream, const char *format, ...) {
    (void)stream;
    (void)format;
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

void
mqtt_reply_error(struct mosquitto *mosq,
                 const char *topic,
                 unsigned long long int cookie,
                 int error,
                 const char *str_msg,
                 int qos,
                 bool retain) {
    (void)mosq;
    (void)topic;
    (void)cookie;
    (void)error;
    (void)str_msg;
    (void)qos;
    (void)retain;
}

void
automation_queue_modbus_result(const request_t *request,
                               int succeeded,
                               const char *reason) {
    (void)request;
    (void)succeeded;
    (void)reason;
}

struct lock_holder {
    request_t request;
    pthread_t thread;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    int locked;
    unsigned int hold_ms;
};

static void *
holder_thread(void *arg) {
    struct lock_holder *holder = arg;
    request_transport_lock(&holder->request);
    pthread_mutex_lock(&holder->mutex);
    holder->locked = 1;
    pthread_cond_signal(&holder->cond);
    pthread_mutex_unlock(&holder->mutex);

    struct timespec pause = {holder->hold_ms / 1000,
                             (long)(holder->hold_ms % 1000) * 1000000L};
    nanosleep(&pause, NULL);
    request_transport_unlock(&holder->request);
    return NULL;
}

static int
start_holder(struct lock_holder *holder,
             const request_t *request,
             unsigned int hold_ms) {
    memset(holder, 0, sizeof(*holder));
    holder->request = *request;
    holder->hold_ms = hold_ms;
    pthread_mutex_init(&holder->mutex, NULL);
    pthread_cond_init(&holder->cond, NULL);
    if (pthread_create(&holder->thread, NULL, holder_thread, holder) != 0) {
        return -1;
    }
    pthread_mutex_lock(&holder->mutex);
    while (!holder->locked) {
        pthread_cond_wait(&holder->cond, &holder->mutex);
    }
    pthread_mutex_unlock(&holder->mutex);
    return 0;
}

static void
finish_holder(struct lock_holder *holder) {
    pthread_join(holder->thread, NULL);
    pthread_cond_destroy(&holder->cond);
    pthread_mutex_destroy(&holder->mutex);
}

static long long
monotonic_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long long)now.tv_sec * 1000LL + now.tv_nsec / 1000000LL;
}

int
main(void) {
    int failures = 0;
    request_t rtu;
    request_t tcp;
    memset(&rtu, 0, sizeof(rtu));
    memset(&tcp, 0, sizeof(tcp));
    rtu.format = 1;
    strncpy(rtu.serial_device, "/dev/ttyUSB0", sizeof(rtu.serial_device) - 1);

    if (request_transport_lock_until(NULL, 0) != 0 ||
        request_transport_lock_until(&tcp, 0) != 0) {
        fprintf(stderr, "non-RTU lock should succeed without lock\n");
        failures++;
    }

    struct lock_holder holder;
    if (start_holder(&holder, &rtu, 80) != 0) {
        fprintf(stderr, "failed to start lock holder\n");
        return 1;
    }
    if (request_transport_lock_until(&rtu, 0) != -1) {
        fprintf(stderr, "zero-timeout lock should fail while held\n");
        failures++;
    }
    if (request_transport_lock_until(&rtu, 25) != -1) {
        fprintf(stderr, "timed lock should time out while held\n");
        failures++;
    }
    finish_holder(&holder);

    if (start_holder(&holder, &rtu, 60) != 0) {
        fprintf(stderr, "failed to start lock holder\n");
        return 1;
    }
    long long start = monotonic_ms();
    int lock_result = request_transport_lock_until(&rtu, 500);
    long long elapsed = monotonic_ms() - start;
    if (lock_result != 0 || elapsed < 20 || elapsed > 500) {
        fprintf(stderr,
                "timed lock should succeed after wait (rc=%d, elapsed=%lldms)\n",
                lock_result,
                elapsed);
        failures++;
    }
    if (lock_result == 0) {
        request_transport_unlock(&rtu);
    }
    finish_holder(&holder);

    if (request_transport_lock_until(&rtu, 0) != 0) {
        fprintf(stderr, "released lock should be acquirable\n");
        failures++;
    } else {
        request_transport_unlock(&rtu);
    }
    return failures == 0 ? 0 : 1;
}
EOF
if ! "$GCC_BIN" -DHAVE_CONFIG_H -I"$ROOT_DIR" -I"$ROOT_DIR/src" \
    -o "$TMPDIR/transport_lock_test" "$TMPDIR/transport_lock_test.c" \
    "$ROOT_DIR/src/request.c" -lmodbus -lpthread \
    >"$SLAVE_BUILD_LOG" 2>&1; then
    echo "----- transport lock test build log -----" >&2
    cat "$SLAVE_BUILD_LOG" >&2
    fail "Failed to build transport lock test"
fi
if ! "$TMPDIR/transport_lock_test"; then
    fail "Timed transport lock test failed"
fi
echo "[INFO] Timed transport lock test passed"

echo "[INFO] Building cross-process serial device lock holder"
cat > "$TMPDIR/device_lock_holder.c" <<'EOF'
#include <fcntl.h>
#include <stdio.h>
#include <sys/file.h>
#include <unistd.h>

int
main(int argc, char **argv) {
    if (argc != 2) {
        return 2;
    }
    int fd = open(argv[1], O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) {
        perror("open");
        return 1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        perror("flock");
        close(fd);
        return 1;
    }
    if (write(STDOUT_FILENO, "LOCKED\n", 7) != 7) {
        close(fd);
        return 1;
    }
    for (;;) {
        pause();
    }
}
EOF
if ! "$GCC_BIN" -o "$TMPDIR/device_lock_holder" \
    "$TMPDIR/device_lock_holder.c" >"$SLAVE_BUILD_LOG" 2>&1; then
    echo "----- device lock holder build log -----" >&2
    cat "$SLAVE_BUILD_LOG" >&2
    fail "Failed to build cross-process serial device lock holder"
fi

# Reset register 10 (index 9) after each reply for the register mismatch test,
# and reset coil 40 (index 39) for the coil mismatch test.
echo "[INFO] Starting RTU slave simulator on $SLAVE_DEV"
"$TMPDIR/rtu_slave_sim" "$SLAVE_DEV" 115200 E 8 1 3 100 9 39 \
    &> "$SLAVE_LOG" &
SLAVE_PID=$!
CLEANUP_PIDS+=("$SLAVE_PID")
wait_for_log "$SLAVE_LOG" "READY " 10 "RTU slave simulator" "$SLAVE_PID"

CONF_FILE="$TMPDIR/openmmg.conf"
AUTOMATION_SCRIPT="$TMPDIR/automation.lua"
cat > "$AUTOMATION_SCRIPT" <<'EOF'
local watched_register = 1
local last_write_ms
local reset_target

function on_modbus_succeeded(event)
    if event.function_code == 16 and event.register_address == watched_register then
        last_write_ms = event.timestamp_ms
        reset_target = event.target
    end
end

function on_timer(event)
    if not reset_target or not last_write_ms
       or event.timestamp_ms - last_write_ms < 1000 then
        return
    end
    last_write_ms = nil
    local ok, err = gateway.submit_write_to(reset_target, watched_register, { 0 })
    assert(ok, err)
end

function on_gateway_stopping(event)
    if not reset_target then
        return
    end
    local ok, err = gateway.submit_write_to(reset_target, 9, { 0 })
    if ok then
        gateway.log("SHUTDOWN_SUBMIT_ACCEPTED")
    else
        gateway.log("SHUTDOWN_SUBMIT_REJECTED " .. tostring(err))
    end
end

function on_before_read_registers(request)
    if request.cookie == 123456787 or request.cookie == 123456788 then
        local values, err = gateway.read_registers(1, 2)
        if values ~= nil then
            gateway.log("LEGACY_HELPER_PROBE values=" .. tostring(values[1]))
            return false, "legacy helper ok " .. tostring(values[1])
        end
        gateway.log("LEGACY_HELPER_PROBE error=" .. tostring(err))
        return false, "legacy helper blocked"
    end
end
EOF
cat > "$CONF_FILE" <<EOF
config mqtt
    option host '127.0.0.1'
    option port '$PORT'
    option reconnect_delay '1'
    option request_topic 'request'
    option response_topic 'response'

config automation
    option script '$AUTOMATION_SCRIPT'

config serial_gateway
    option id '$SERIAL_ID'
    option device '$MASTER_ALIAS'
    option baudrate '115200'
    option parity 'even'
    option data_bits '8'
    option stop_bits '1'
    option slave_id '3'

config rule
    option serial_id '$SERIAL_ID'
    option slave_id '3'
    option function '3'
    option register_address '1-10'

config rule
    option serial_id '$SERIAL_ID'
    option slave_id '3'
    option function '5'
    option register_address '20-40'

config rule
    option serial_id '$SERIAL_ID'
    option slave_id '3'
    option function '6'
    option register_address '5-10'

config rule
    option serial_id '$SERIAL_ID'
    option slave_id '3'
    option function '15'
    option register_address '20-25'

config rule
    option serial_id '$SERIAL_ID'
    option slave_id '3'
    option function '16'
    option register_address '1-10'
EOF

echo "[INFO] Starting openmmg with config $CONF_FILE"
"$BINARY" -c "$CONF_FILE" -d \
    &> "$OPENMMG_LOG" &
OPENMMG_PID=$!
CLEANUP_PIDS+=("$OPENMMG_PID")
OPENMMG_CLIENT_ID="openmmg_client_${OPENMMG_PID}"
wait_for_log "$OPENMMG_LOG" "starting Open MQTT Modbus Gateway" 5 \
    "openmmg startup" "$OPENMMG_PID"
wait_for_log "$OPENMMG_LOG" "connection error" 5 \
    "openmmg startup with unavailable broker" "$OPENMMG_PID"

if ! kill -0 "$OPENMMG_PID" 2>/dev/null; then
    fail "openmmg exited while the broker was unavailable"
fi

echo "[INFO] Launching mosquitto broker on port $PORT"
"$MOSQUITTO" -p "$PORT" -v &> "$MOSQ_LOG" &
MOSQUITTO_PID=$!
CLEANUP_PIDS+=("$MOSQUITTO_PID")
wait_for_port_open "$PORT" 10 "$MOSQUITTO_PID"
wait_for_log "$MOSQ_LOG" "Received SUBSCRIBE from $OPENMMG_CLIENT_ID" 15 \
    "openmmg MQTT subscription" "$OPENMMG_PID"

start_subscriber() {
    local file="$1"
    local count="$2"
    LAST_SUB_CLIENT_ID="sub_$$_${RANDOM}_${RANDOM}"
    "$MOSQUITTO_SUB" -h 127.0.0.1 -p "$PORT" \
        -i "$LAST_SUB_CLIENT_ID" -t response -C "$count" \
        > "$file" 2>> "$SUB_ERR_LOG" &
    LAST_SUB_PID=$!
    CLEANUP_PIDS+=("$LAST_SUB_PID")
    wait_for_log "$MOSQ_LOG" "Received SUBSCRIBE from $LAST_SUB_CLIENT_ID" 10 \
        "subscriber $LAST_SUB_CLIENT_ID" "$LAST_SUB_PID"
}

wait_for_subscriber() {
    local pid="$1"
    local timeout_s="$2"
    local label="$3"
    wait_for_process_exit "$pid" "$timeout_s" "$label"
    if ! wait "$pid"; then
        fail "Subscriber failed while waiting for $label"
    fi
}

publish_request() {
    local payload="$1"
    local label="${2:-request}"
    if ! "$MOSQUITTO_PUB" -h 127.0.0.1 -p "$PORT" -t request -m "$payload" \
        >/dev/null 2>> "$SUB_ERR_LOG"; then
        fail "Failed to publish $label request: $payload"
    fi
}

perform_request() {
    local cookie="$1"
    local payload="$2"
    local label="$3"
    local timeout_s="${4:-15}"
    local response_file="$TMPDIR/response_${cookie}.txt"
    start_subscriber "$response_file" 1
    local sub_pid="$LAST_SUB_PID"
    publish_request "$payload" "$label"
    wait_for_subscriber "$sub_pid" "$timeout_s" "$label response (cookie $cookie)"
    LAST_RESPONSE="$(cat "$response_file")"
}

expect_response() {
    local cookie="$1"
    local payload="$2"
    local expected="$3"
    local label="$4"
    local timeout_s="${5:-15}"
    perform_request "$cookie" "$payload" "$label" "$timeout_s"
    if [[ "$LAST_RESPONSE" != "$expected" ]]; then
        fail "Unexpected $label response: '$LAST_RESPONSE' (expected '$expected')"
    fi
    echo "[INFO] $label passed: $LAST_RESPONSE"
}

echo "[INFO] Verifying initial RTU read"
expect_response "$COOKIE" \
    "1 $COOKIE $SERIAL_ID 5 3 3 1 2" \
    "$COOKIE OK 100 200" \
    "initial RTU read"

echo "[INFO] Verifying server-side max request timeout"
expect_response 123456783 \
    "1 123456783 $SERIAL_ID 60 3 3 1 1" \
    "123456783 OK 100" \
    "request timeout at default 60 limit"
expect_response 123456784 \
    "1 123456784 $SERIAL_ID 61 3 3 1 1" \
    "123456784 ERROR: INVALID REQUEST" \
    "request timeout above default 60 limit"

echo "[INFO] Verifying cross-process serial device locking"
DEVICE_LOCK_LOG="$TMPDIR/device_lock_holder.log"
"$TMPDIR/device_lock_holder" "$MASTER_DEV" > "$DEVICE_LOCK_LOG" 2>&1 &
DEVICE_LOCK_PID=$!
CLEANUP_PIDS+=("$DEVICE_LOCK_PID")
wait_for_log "$DEVICE_LOCK_LOG" "LOCKED" 5 \
    "cross-process serial device lock holder" "$DEVICE_LOCK_PID"
expect_response 123456785 \
    "1 123456785 $SERIAL_ID 1 3 3 1 1" \
    "123456785 ERROR: transport busy" \
    "request blocked by cross-process serial lock"
echo "[INFO] Verifying legacy Lua helper respects cross-process serial lock"
expect_response 123456787 \
    "1 123456787 $SERIAL_ID 1 3 3 1 1" \
    "123456787 ERROR: legacy helper blocked" \
    "legacy Lua helper blocked by cross-process serial lock" 15
if ! grep -qF 'LEGACY_HELPER_PROBE error=auxiliary read was blocked or could not connect' \
    "$OPENMMG_LOG" 2>/dev/null; then
    fail "Legacy Lua helper did not report blocked transport while device lock was held"
fi
kill "$DEVICE_LOCK_PID" >/dev/null 2>&1 || true
wait "$DEVICE_LOCK_PID" 2>/dev/null || true
expect_response 123456786 \
    "1 123456786 $SERIAL_ID 5 3 3 1 1" \
    "123456786 OK 100" \
    "request after cross-process serial lock release"
expect_response 123456788 \
    "1 123456788 $SERIAL_ID 5 3 3 1 1" \
    "123456788 ERROR: legacy helper ok 100" \
    "legacy Lua helper after cross-process serial lock release" 15
if ! grep -qF 'LEGACY_HELPER_PROBE values=100' "$OPENMMG_LOG" 2>/dev/null; then
    fail "Legacy Lua helper did not succeed after device lock release"
fi

echo "[INFO] Verifying SIGHUP is handled without terminating or reconnecting"
SIGHUP_LOG_LINES="$(wc -l < "$OPENMMG_LOG")"
kill -HUP "$OPENMMG_PID"
if ! kill -0 "$OPENMMG_PID" 2>/dev/null; then
    fail "openmmg terminated on SIGHUP"
fi
expect_response 123456780 \
    "1 123456780 $SERIAL_ID 5 3 3 1 1" \
    "123456780 OK 100" \
    "post-SIGHUP RTU read"
if tail -n +"$((SIGHUP_LOG_LINES + 1))" "$OPENMMG_LOG" |
    grep -q "connection error"; then
    fail "SIGHUP caused an MQTT connection error/reconnect"
fi
echo "[INFO] SIGHUP smoke test passed"

CONCURRENT_RESPONSE_FILE="$TMPDIR/concurrent_responses.txt"
echo "[INFO] Verifying concurrent RTU requests are serialized"
REQUEST_LINES_BEFORE="$(count_simulator_requests)"
start_subscriber "$CONCURRENT_RESPONSE_FILE" 4
CONCURRENT_SUB_PID="$LAST_SUB_PID"
CONCURRENT_PAYLOADS=(
    "1 123456793 $SERIAL_ID 5 3 3 1 1"
    "1 123456794 $SERIAL_ID 5 3 3 2 1"
    "1 123456795 $SERIAL_ID 5 3 3 1 2"
    "1 123456796 $SERIAL_ID 5 3 3 1 3"
)
CONCURRENT_EXPECTED=(
    "123456793 OK 100"
    "123456794 OK 200"
    "123456795 OK 100 200"
    "123456796 OK 100 200 0"
)
CONCURRENT_PUBLISH_PIDS=()
for CONCURRENT_PAYLOAD in "${CONCURRENT_PAYLOADS[@]}"; do
    "$MOSQUITTO_PUB" -h 127.0.0.1 -p "$PORT" -t request \
        -m "$CONCURRENT_PAYLOAD" >/dev/null 2>> "$SUB_ERR_LOG" &
    CONCURRENT_PUBLISH_PIDS+=("$!")
    CLEANUP_PIDS+=("$!")
done
for CONCURRENT_PUBLISH_PID in "${CONCURRENT_PUBLISH_PIDS[@]}"; do
    if ! wait "$CONCURRENT_PUBLISH_PID"; then
        fail "Failed to publish concurrent RTU request"
    fi
done
wait_for_subscriber "$CONCURRENT_SUB_PID" 20 "concurrent RTU responses"
if [[ "$(wc -l < "$CONCURRENT_RESPONSE_FILE")" -ne 4 ]]; then
    fail "Expected 4 concurrent responses, got: $(cat "$CONCURRENT_RESPONSE_FILE")"
fi
for CONCURRENT_RESPONSE in "${CONCURRENT_EXPECTED[@]}"; do
    if ! grep -qxF -- "$CONCURRENT_RESPONSE" "$CONCURRENT_RESPONSE_FILE"; then
        fail "Missing concurrent response '$CONCURRENT_RESPONSE' in: $(cat "$CONCURRENT_RESPONSE_FILE")"
    fi
done
REQUEST_LINES_AFTER="$(count_simulator_requests)"
if ((REQUEST_LINES_AFTER - REQUEST_LINES_BEFORE < 4)); then
    fail "Expected 4 serialized simulator requests, observed $((REQUEST_LINES_AFTER - REQUEST_LINES_BEFORE))"
fi
echo "[INFO] Concurrent RTU serialization test passed"

RESET_WRITE_COOKIE=123456791
echo "[INFO] Verifying automation resets an inactive register"
expect_response "$RESET_WRITE_COOKIE" \
    "1 $RESET_WRITE_COOKIE $SERIAL_ID 5 3 16 1 1 55" \
    "$RESET_WRITE_COOKIE OK" \
    "automation reset write"

RESET_READ_COOKIE=123456792
RESET_READ_OK=0
for ((attempt = 1; attempt <= 40; attempt++)); do
    perform_request "$RESET_READ_COOKIE" \
        "1 $RESET_READ_COOKIE $SERIAL_ID 5 3 3 1 1" \
        "inactivity reset read" 10
    if [[ "$LAST_RESPONSE" == "$RESET_READ_COOKIE OK 0" ]]; then
        RESET_READ_OK=1
        break
    fi
    sleep 0.25
done
if ((RESET_READ_OK != 1)); then
    fail "Inactivity reset failed: last response '$LAST_RESPONSE'"
fi
echo "[INFO] Automation reset integration test passed: $LAST_RESPONSE"

echo "[INFO] Verifying write read-back for functions 5, 6, 15, and 16"
expect_response 123456797 \
    "65 123456797 $SERIAL_ID 5 3 5 21 1" \
    "123456797 OK" \
    "verified function 5 coil write"
expect_response 123456798 \
    "65 123456798 $SERIAL_ID 5 3 6 7 4321" \
    "123456798 OK" \
    "verified function 6 register write"
expect_response 123456799 \
    "65 123456799 $SERIAL_ID 5 3 15 22 2 1,0" \
    "123456799 OK" \
    "verified function 15 coil write"
expect_response 123456800 \
    "65 123456800 $SERIAL_ID 5 3 16 5 1 77" \
    "123456800 OK" \
    "verified function 16 register write"

EXPECTED_VERIFY_MISMATCH="123456801 ERROR: readback mismatch at register 10: expected 42"
expect_response 123456801 \
    "65 123456801 $SERIAL_ID 5 3 16 10 1 42" \
    "$EXPECTED_VERIFY_MISMATCH" \
    "verify register mismatch"
EXPECTED_COIL_MISMATCH="123456802 ERROR: readback mismatch at register 40: expected 1"
expect_response 123456802 \
    "65 123456802 $SERIAL_ID 5 3 5 40 1" \
    "$EXPECTED_COIL_MISMATCH" \
    "verify coil mismatch"

VERBOSE_VERIFY_COOKIE=123456803
VERBOSE_VERIFY_FILE="$TMPDIR/verify_verbose.txt"
echo "[INFO] Verifying VERIFY+VERBOSE format 193 state ordering"
start_subscriber "$VERBOSE_VERIFY_FILE" 2
VERBOSE_SUB_PID="$LAST_SUB_PID"
publish_request \
    "193 $VERBOSE_VERIFY_COOKIE $SERIAL_ID 5 3 16 8 1 88" \
    "verify+verbose write"
wait_for_subscriber "$VERBOSE_SUB_PID" 20 "VERIFY+VERBOSE responses"
mapfile -t VERBOSE_LINES < "$VERBOSE_VERIFY_FILE"
if [[ "${#VERBOSE_LINES[@]}" -ne 2 ]]; then
    fail "Expected 2 VERIFY+VERBOSE messages, got: $(cat "$VERBOSE_VERIFY_FILE")"
fi
EXPECTED_STATE="$VERBOSE_VERIFY_COOKIE STATE ACCEPTED"
EXPECTED_FINAL="$VERBOSE_VERIFY_COOKIE OK"
if [[ "${VERBOSE_LINES[0]}" != "$EXPECTED_STATE" ||
    "${VERBOSE_LINES[1]}" != "$EXPECTED_FINAL" ]]; then
    fail "Unexpected VERIFY+VERBOSE ordering: '${VERBOSE_LINES[0]}' then '${VERBOSE_LINES[1]}'"
fi
echo "[INFO] VERIFY+VERBOSE integration test passed: ${VERBOSE_LINES[0]} -> ${VERBOSE_LINES[1]}"

BLOCKED_COOKIE=123456790
echo "[INFO] Verifying serial filter blocks an out-of-range request"
EXPECTED_BLOCKED_RESPONSE="$BLOCKED_COOKIE ERROR: MESSAGE BLOCKED"
expect_response "$BLOCKED_COOKIE" \
    "1 $BLOCKED_COOKIE $SERIAL_ID 5 3 3 11 1" \
    "$EXPECTED_BLOCKED_RESPONSE" \
    "blocked serial filter request"

echo "[INFO] Verifying graceful shutdown while the broker is unavailable"
kill "$MOSQUITTO_PID" >/dev/null 2>&1 || true
wait_for_process_exit "$MOSQUITTO_PID" 5 "mosquitto broker"
wait "$MOSQUITTO_PID" 2>/dev/null || true
wait_for_port_closed "$PORT" 5
REQUEST_LINES_BEFORE_SHUTDOWN="$(count_simulator_requests)"
kill -TERM "$OPENMMG_PID"
wait_for_process_exit "$OPENMMG_PID" 10 "openmmg graceful shutdown"
if ! wait "$OPENMMG_PID"; then
    fail "openmmg reported failure during graceful shutdown"
fi
if ! grep -q 'SHUTDOWN_SUBMIT_' "$OPENMMG_LOG" 2>/dev/null; then
    fail "openmmg did not run on_gateway_stopping during shutdown"
fi
if grep -q 'SHUTDOWN_SUBMIT_ACCEPTED' "$OPENMMG_LOG" 2>/dev/null; then
    for ((attempt = 1; attempt <= 10; attempt++)); do
        REQUEST_LINES_AFTER_SHUTDOWN="$(count_simulator_requests)"
        if ((REQUEST_LINES_AFTER_SHUTDOWN > REQUEST_LINES_BEFORE_SHUTDOWN)); then
            fail "Internal request submitted during shutdown reached the RTU bus"
        fi
        sleep 0.1
    done
fi
echo "[INFO] Graceful disconnected shutdown test passed"
echo "[INFO] Integration test suite passed"
