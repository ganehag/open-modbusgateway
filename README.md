# Open MQTT to Modbus Gateway

`openmmg` accepts Modbus requests on MQTT and forwards them to Modbus TCP or
RTU devices. It is a small C daemon built on [libmosquitto](https://mosquitto.org/)
and [libmodbus](https://libmodbus.org/). It supports explicit access rules,
optional TLS and Lua automation, write read-back verification (`VERIFY`), and
verbose accepted-state replies (`VERBOSE`).

It started as a replacement for Teltonika's `modbusgateway`, but it is now its
own project and is not protocol-compatible with that program.

The gateway is deliberately conservative: a request must match an explicit
rule before it reaches a device. MQTT authentication is useful, but it is not a
substitute for limiting what may be read or written.

## Build and run

Install the usual build tools plus development packages for CUnit, libmodbus,
libmosquitto, and (optionally, for Lua automation) Lua 5.1–5.4 or LuaJIT. Then:

```sh
autoreconf -fi
./configure --prefix=/usr
make
make check
```

Run the daemon with an explicit configuration file while setting it up:

```sh
src/openmmg -c /etc/openmmg/openmmg.conf
```

`src/openmmg.conf.example` is a starting point. Without `-c`, the daemon looks
only for `/etc/openmmg/openmmg.conf` and `/etc/openmmg/settings.conf`, in that
order; `./openmmg.conf` is not searched, so use `-c ./openmmg.conf` for a local
configuration file. If the first existing file is invalid, startup fails
instead of silently combining it with a later fallback. Relative Lua `script`
paths and TLS `ca_cert_path`, `cert_path`, and `key_path` paths are resolved
relative to the directory containing the configuration file and made absolute
before daemonizing.

Pass `-D` to run as a daemon. The daemon writes `/var/run/openmmg.pid`, holds
an exclusive lock on it, and removes that file on clean shutdown only if the
path still refers to the inode it locked. The parent waits until local setup,
including configuration, Lua, MQTT/TLS initialization, and logfile opening,
succeeds before reporting success; an unreachable broker is retried in the
background. Daemon startup fails if `/var/log/openmmg.log` cannot be opened
safely. The daemon runs with umask `077`, redirects standard input, output,
and error to `/dev/null`, and closes inherited descriptors above standard
error except those needed for startup and the configuration lock. Log files
are opened with `O_NOFOLLOW`; regular log files must have a single link, and
symlinks, FIFOs, devices other than `/dev/null`, or files owned by another
user in an untrusted directory are rejected. The PID file and regular log
files are forced to mode `0600`. In both foreground and daemon modes the
gateway disables core dumps (`RLIMIT_CORE` set to zero) and, on Linux, marks
itself non-dumpable with `prctl(PR_SET_DUMPABLE, 0)` early at startup and
again after a privilege drop, to limit exposure of MQTT passwords and TLS keys
in memory; failures to apply these limits are logged and do not abort startup.

The gateway ignores `SIGPIPE`. In daemon mode, `SIGHUP` reopens the configured
daemon log file (`/var/log/openmmg.log`) without stopping the gateway or
reconnecting MQTT; foreground mode logs to standard error and has no managed
log file, so `SIGHUP` log reopening is a no-op there. On `SIGINT` or `SIGTERM`, it
stops accepting new requests, cancels workers waiting for transport or serial
device locks, drains active Modbus requests, and runs shutdown callbacks; if
active requests do not complete within the ~10-second grace period, it
force-exits. Pending automation events are processed in bounded batches and
stop when shutdown begins. Broker connect attempts retry after `EINTR`
(including `SIGHUP`/`SIGTERM`), the daemon parent is notified before a
blocking broker connect begins, and reconnect backoff is interruptible.

Useful development checks:

```sh
make check
make -C test check TESTS=request_tests
./configure --enable-lua --prefix=/usr && make integration-check
make coverage       # requires gcovr
make -C test lua-example-check           # requires luac
make -C test lua-example-check-luajit    # requires luajit
```

`make check` builds and runs two CUnit binaries: `openmmg_tests` covers
configuration parsing, filtering, IP ranges, MQTT request parsing, and Lua
automation, while `request_tests` exercises the real `src/request.c`
implementation (validation bounds, register string formatting, serial transport
locking, and request lifecycle/shutdown handling). The second command runs only
the `request_tests` suite after building the test binaries.

The integration test requires a build configured with `--enable-lua` and the
`socat`, `mosquitto`, and `mosquitto-clients` tools. It creates virtual serial
ports, starts a local Mosquitto broker, and exercises RTU filtering, concurrent
requests, and Lua automation.

When running as root, the configuration file must be a regular file owned by
root in a root-owned directory without group/world write access, and the
regular-file ownership/mode requirement also applies to configured script and
TLS file paths. Relative script/TLS paths are resolved against the directory
of the opened configuration descriptor rather than a later pathname lookup;
absolute script/TLS paths are canonicalized as well.

`configure` probes for supported compiler and linker hardening options and
adds each only when it builds and links successfully: `-fstack-protector-strong`,
`-D_FORTIFY_SOURCE=2` (skipped when `_FORTIFY_SOURCE` is already defined or the
compiler rejects it, for example at `-O0`), `-Wformat
-Werror=format-security`, `-fstack-clash-protection`, `-Wl,-z,relro,-z,now`,
and `-fPIE -pie`. Unsupported options are skipped silently after the configure
check, and user-supplied `CFLAGS`/`LDFLAGS` such as sanitizer flags are
preserved. Local Autotools builds do not strip symbols; packaging systems such
as OpenWrt may still strip installed binaries.

## MQTT request format

Publish requests to the configured request topic. Replies are published on the
configured response topic. Fields are whitespace-separated; register values for
functions 15 and 16 are comma-separated and contain no spaces.

### Modbus TCP

```text
0 COOKIE IP_TYPE IP PORT TIMEOUT SLAVE_ID FUNCTION ADDRESS COUNT_OR_VALUE [VALUES]
```

`IP_TYPE` is `0` for IPv4, `1` for IPv6, and `2` for a hostname. `PORT` must be
a canonical decimal TCP port from 1 to 65535 (digits only, with no sign or
leading zero); rule-side TCP port matching uses the same strict parsing.
`ADDRESS` is one-based, as it is in most Modbus documentation; the gateway
converts it for libmodbus.

The first field is a format/type byte. Bits 0-3 select the request type (`0` for
Modbus TCP, `1` for Modbus RTU), bits 4-5 are reserved and must be zero, bit 6
(`0x40`) enables write read-back verification, and bit 7 (`0x80`) enables
verbose state replies. Normal requests therefore start with `0` or `1`;
verify requests start with `64` or `65`; verbose requests with `128` or `129`;
and verify plus verbose requests with `192` or `193`.

Example: read two holding registers from unit 1 at 192.0.2.10:502:

```text
0 1001 0 192.0.2.10 502 5 1 3 1 2
```

### Modbus RTU

```text
1 COOKIE SERIAL_ID TIMEOUT SLAVE_ID FUNCTION ADDRESS COUNT_OR_VALUE [VALUES]
```

`SERIAL_ID` names a `config serial_gateway` entry. Its device and line settings
come from the configuration, never from the MQTT message. A fixed `slave_id`
in that entry replaces the one in the message.

```text
1 1002 boiler 5 1 3 1 2
```

Supported functions are 1, 2, 3, 4, 5, 6, 15, and 16. Read requests allow up
to 125 values; functions 15 and 16 allow up to 123. Numeric request fields
(including cookie, timeout, slave ID, function, address, count, and write
values) must use canonical decimal notation with no signs or leading zeros
except `0` itself. The parser rejects extra fields, malformed numbers,
out-of-range values, binary payloads, and request payloads larger than 2 KiB.
Retained requests are rejected so reconnecting the gateway cannot replay an old
Modbus operation.

### Replies

```text
COOKIE OK
COOKIE OK VALUE [VALUE ...]
COOKIE ERROR: MESSAGE
```

Write requests return `OK`. Read requests return one value per requested coil
or register. Rejected requests get an error reply using the same cookie whenever
the cookie could be parsed. If rejection happens before a valid cookie can be
parsed (for example a malformed format byte or cookie, binary or oversized
payload, retained request, or missing payload), the error reply uses cookie
`0`. Error replies are never retained, even when `retain` is enabled, so a
reconnecting client cannot receive a stale failure; final `OK` replies follow
the configured `retain` setting. Failed MQTT publish attempts are logged with
the libmosquitto error reason; with MQTT v5, publish completion reason codes are
logged as well. Completed Modbus results are queued while the broker connection
or request subscription is unavailable and published once it is usable again;
retryable publish failures leave the result queued without re-running response
automation hooks. Rejected-request error replies, rejection automation events,
validation/publish diagnostic logs, blocked-request log lines, and Lua
script-error logs are rate limited to bound reply, callback, and log
amplification from floods of invalid messages.

A write request with the `VERIFY` flag (`0x40`) reads the written registers or
coils back after the write succeeds and compares them with the requested values.
The flag is accepted only for write functions 5, 6, 15, and 16; read requests
with it are rejected as invalid. The reply is `OK` only if the read-back matches
exactly; otherwise it is an `ERROR` reply with a reason such as
`readback mismatch at register ...` or `readback failed: ...`. Mismatch errors
identify the register and expected value but do not disclose the actual
read-back value. The write has already been applied even when verification
fails, so an `ERROR` reply does not mean the write did not execute. Verification
is a raw register/bits comparison at that moment, not an atomic guarantee:
another master can overwrite the value, the device may clamp or scale it, and
self-resetting command registers can change immediately, causing a read-back
mismatch even though the write was accepted.

For a verbose request (`0x80`), the gateway also publishes a non-retained state
message using the configured response QoS after the request has been accepted
for execution and before the final reply:

```text
COOKIE STATE ACCEPTED
```

The final `OK` or `ERROR` reply remains the terminator. Rejected requests only
receive the error reply and do not publish a state message.

## Access rules and security

No rule means no access. TCP and serial rules are separate: a serial rule does
not permit TCP traffic, and vice versa.

A rule covers a target, slave ID, function, and register range. For reads and
multi-value writes, the whole requested span must fit inside the range. A rule
for registers `1-10` does not permit a ten-register request starting at 10.
Rules are evaluated in the order they appear in the configuration; the first
matching rule allows the request.

Use TLS for the MQTT connection in production. When TLS is configured (with
`ca_cert_path`), the gateway defaults to `tlsv1.2` and `verify_ca_cert` true,
which verifies both the broker certificate chain against the configured CA and
the broker hostname. `tls_version` accepts `tlsv1.2` and `tlsv1.3`; `tlsv1.3`
requires a broker and a libmosquitto/OpenSSL build that support TLS 1.3.
Because libmosquitto maps this setting to OpenSSL's minimum protocol version,
`tlsv1.2` can still negotiate TLS 1.3 with a capable broker. Legacy protocol
versions (`tlsv1.0`, `tlsv1.1`, `sslv3`, and so on) are rejected during
configuration validation, including for programmatically constructed configs.
Keep `verify_ca_cert` true in production:
setting it to `false` disables both CA-chain and hostname verification, making
the connection insecure and vulnerable to interception or spoofing. Running
without certificate verification is acceptable only in isolated test
environments.

At startup, after the daemon log file is open (or before entering the main loop
in foreground mode), the gateway logs fixed warning messages without including
credentials for insecure configurations: MQTT username/password configured
without TLS, TLS configured with `verify_ca_cert=false`,
`max_inflight_requests` above 100, and running as root without an effective uid
drop (including `run_as_group` without `run_as_user`). These warnings do not
prevent startup. `clean_session=false` is rejected by configuration validation
rather than warned about.

Operational hardening:

- Treat broker ACLs as mandatory. Only trusted clients should be allowed to
  publish to the request topic; clients that do not need to issue Modbus
  requests must not be able to publish there.
- Persistent MQTT sessions are not supported for request processing:
  `clean_session=false` is rejected by configuration validation, because a
  broker can queue requests while the gateway is offline and replay them on
  reconnect even though retained messages are rejected.
- The response topic is shared by all requests. Caller-supplied cookies are not
  authentication: any client allowed to publish can choose another client's
  cookie, and replies (including error details) are visible to every client
  allowed to subscribe to the response topic and can be used to probe policy or
  device behavior. Restrict response-topic subscriptions with broker ACLs and do
  not treat cookies as secrets or capabilities.
- Every request in flight can occupy a worker and one of the
  `max_inflight_requests` slots until its Modbus timeout expires. An untrusted
  publisher can tie up all slots by flooding requests with long timeouts;
  restrict the request topic and tune `max_inflight_requests` and timeouts.
- Set the broker's `max_packet_size` to a small value appropriate for your
  requests (for example 4096 bytes; the gateway rejects request payloads above
  2 KiB) so oversized messages are rejected before delivery.
- Single-instance locking is applied in both foreground and daemon mode by
  taking an exclusive `flock()` on the opened configuration file inode itself
  (cross-UID and immune to lock-path squatting or unlinking), plus a shared
  path lock file under the root-owned sticky directory `/run/openmmg`
  (`config-<hash>.lock`). Unprivileged callers rely on the config inode lock
  if `/run/openmmg` is unavailable; root fails closed if its lock namespace
  cannot be opened. A second process using the same config fails even if the
  config is replaced atomically or reached through a symlink. The config is
  parsed from a duplicate of the locked descriptor; deleted `/proc/self/fd`
  alias paths are normalized before hashing. Regular files supplied through
  `/dev/stdin` or `/dev/fd/N` are still locked; only genuine non-regular pipe
  sources skip the lock with a warning. Serial transactions additionally take
  an OS advisory lock tied to the actually opened serial device inode,
  covering alias paths and multiple processes. In-process RTU transport locks
  are tracked per canonical device path rather than in a fixed hash-stripe
  table, so unrelated devices never block each other.
- Log rotation is not automatic, but an external rotation tool (for example
  `logrotate`) can rotate the daemon log file and send `SIGHUP` to reopen the
  configured log path; reopening applies the same `O_NOFOLLOW`, owner,
  link-count, and regular-file checks, and if reopening fails the daemon keeps
  the previous stream and logs the failure. The daemon log descriptor is
  handed to the runtime user with `fchown`, not by pathname; startup validates
  the resolved parent directory and rejects unsafe parents, and root-owned
  startup rejects non-root-owned log files in sticky or world-writable parent
  directories. The daemon PID file is likewise opened relative to a verified
  parent directory. This applies only
  to the daemon's configured log file; foreground logging goes to standard
  error, so `SIGHUP` reopening is a no-op. Keep log permissions restrictive,
  and ensure the runtime user owns the rotated log file or can create a new
  file in the log directory if it must reopen after rotation.
- Request text is sanitized before logging (blocked-request payloads are
  truncated and non-printable characters replaced). Error replies never include
  the actual read-back value and are never retained. Rejected-request error
  replies, rejection automation events, and blocked-request log lines are rate
  limited per second.

RTU traffic to the same serial device is serialized in-process and across
processes via an OS advisory lock on the device. Different devices may run in
parallel. `max_inflight_requests` (1–256) limits all active Modbus
transactions; a new request receives a capacity error when the limit is
reached. Incoming request timeouts are bounded by `max_request_timeout`
(default 60, configurable 1–999 seconds) and rejected above it; requests that
cannot acquire the serial transport within their timeout fail with
`transport busy`. A request's timeout is a total deadline covering transport
and device lock waits, TCP/RTU connect, the Modbus transaction, and any
`VERIFY` read-back.

Treat the configuration file as sensitive when it contains MQTT passwords or
client keys. Do not put live credentials in the example configuration. Local
configuration files under `src/` and test certificates under `src/cert/` are
ignored by Git; the tracked starting point is `src/openmmg.conf.example`.

## Configuration

The format is intentionally small:

```text
config section_name
    option name 'value'
```

Section and option names are exact. Unknown options, bad booleans, malformed
numeric values, embedded NUL bytes, duplicate `serial_gateway` IDs, and rule
`serial_id` values that do not name a declared serial gateway (except `*`) make
configuration loading fail rather than being ignored. Numeric values—including
ports, slave IDs, function codes, baud rates, serial bit settings, and CIDR
prefix lengths—and every endpoint of a register/port range must use canonical
decimal notation: digits only, with no `+`/`-` sign, whitespace, or leading
zeros (except `0` itself). In comma-separated port/register range lists,
list-formatting whitespace is allowed only immediately after a comma (for
example `'502, 5020-5025'` or `'1-100,    50-200'`); whitespace at the start or
end of the list, before a comma, or around the `-` range separator is rejected.
Values must use matching single or double quotes; `#` starts a comment only
outside a quoted value. Invalid UTF-8 and C0/C1 control code points other
than tab are rejected in option values. Configuration files are limited to 256 `config rule`
sections and 64 `config serial_gateway` sections; `max_inflight_requests` is
limited to `1`–`256` and `max_request_timeout` to `1`–`999`. Request and
response topics must not overlap, because the gateway must never consume its
own replies.

Here is a minimal RTU configuration:

```text
config mqtt
    option host '127.0.0.1'
    option port '1883'
    option request_topic 'request'
    option response_topic 'response'
    option max_inflight_requests '20'

config serial_gateway
    option id 'boiler'
    option device '/dev/ttyUSB0'
    option baudrate '9600'
    option parity 'even'
    option data_bits '8'
    option stop_bits '1'
    option slave_id '1'

config rule
    option serial_id 'boiler'
    option slave_id '1'
    option function '3'
    option register_address '1-100'
```

`config mqtt` supports `host`, `port`, `keepalive`, `reconnect_delay`,
`max_inflight_requests` (canonical integer `1`–`256`, default `20`),
`max_request_timeout` (`1`–`999`, default `60`), `run_as_user`, `run_as_group`,
`username`, `password`, `client_id`, `qos`, `retain`,
`mqtt_protocol`, `tls_version` (`tlsv1.2`, the default, or `tlsv1.3`),
`clean_session`, certificate paths, `verify_ca_cert`, `request_topic`, and
`response_topic`.

`clean_session` must be true (`true` or `1`) or omitted; `false`/`0` is rejected
because queued persistent-session requests can replay after reconnect. When
`run_as_user` and/or `run_as_group` are configured, the gateway resolves them
before daemonizing. After opening the daemon log/PID files (daemon mode) and
before loading Lua or initializing MQTT/TLS, it clears or initializes
supplementary groups and changes gid; it changes uid only when `run_as_user` is
set. Setting `run_as_group` alone leaves the uid unchanged (still root when
started as root), so set both `run_as_user` and `run_as_group` (or use
`run_as_user` alone) when uid privilege drop is required. In daemon mode, the
daemon log file ownership is transferred to the runtime user/group. The runtime
user must be able to read the configured TLS CA/client certificate and key files
and the Lua script (all opened after the drop), must have read/write access to
the configured serial device nodes (for example via the `dialout` group), and
must be able to access the log file and its directory if log rotation with
`SIGHUP` creates or reopens files. In daemon mode, an unprivileged runtime user
may lack directory permission to unlink a root-owned `/var/run/openmmg.pid` on
shutdown; the advisory lock is still released and a later privileged start can
reuse the path.

`keepalive` accepts `0` (disabled) or `5`–`65535`; libmosquitto rejects
non-zero values below 5. `keepalive` and the positive, seconds-based
`reconnect_delay` control the broker connection. The gateway
keeps retrying
when the broker is unavailable at startup or disconnects later. `qos` applies
to both the request subscription and response publications, while `retain`
controls final `OK` response publications (verbose state updates and error
replies are always non-retained). If the broker rejects the request-topic
subscription (including a SUBACK rejection), the gateway logs the failure,
disconnects, and retries after `reconnect_delay`; `on_mqtt_connected` is emitted
only after the broker accepts the subscription.

`config serial_gateway` requires `id` and `device` (an absolute path; relative
device paths are rejected so daemon mode's `chdir("/")` cannot change the
target); it also accepts `baudrate`
(`300`–`4000000`), `parity` (exactly `none`, `even`, or `odd`), `data_bits`
(`5`–`8`), `stop_bits` (`1` or `2`), and an optional fixed `slave_id`. Parity
values are lowercase full words; uppercase variants and single-letter aliases
such as `N`, `E`, and `O` are rejected. Gateway IDs and rule `serial_id` values
accept ASCII letters, digits, `_`, `-`, and `.`; rule `serial_id` also accepts
the `*` wildcard. `serial_gateway` IDs must be unique; duplicate definitions
are rejected instead of replacing an earlier entry.

Each `config rule` has `slave_id`, `function`, and `register_address`, plus
either TCP target fields (`ip` and a required `port`) or a `serial_id`. TCP
rules must specify a port explicitly; there is no implicit any-port rule.
Register and port options accept a number, a range such as `10-20`, or a
comma-separated list of ranges. For TCP rules, `ip` accepts an IPv4 or IPv6
CIDR range or an exact hostname. An IPv4-mapped IPv6 range must use a prefix
length of at least 96 (`/96`–`/128`); any IPv6 CIDR whose network intersects
`::ffff:0:0/96` is rejected (including `::/0`, `::/64`, and `::/80`). Prefer
ordinary IPv4 CIDR notation for IPv4 networks. Bare IPv4-looking strings are
not accepted as hostname rules; use `/32` for a single IPv4 address. For
serial rules, `serial_id` must name a
declared `config serial_gateway` entry; `*` matches any serial gateway, subject
to the rule's other fields. Register ranges are one-based, so zero is not a
valid rule endpoint.

TCP hostname rules are DNS-pinned during configuration validation. Each unique
hostname is resolved once at startup with `getaddrinfo` and the result is
copied to every port/register slice of the rule; startup fails if resolution
fails, returns no supported numeric address, or returns any unspecified,
link-local, multicast, broadcast, or scoped IPv6 address (the whole hostname
is rejected fail-closed). Loopback addresses are accepted only for `localhost`
names; startup DNS answers for hostname rules should still be considered part
of the trusted configuration. IPv6 translation prefixes (`64:ff9b::/96`,
`64:ff9b:1::/48`, `2002::/16`, `2001::/32`, and `::/96`) are also rejected
during hostname pinning. Up to four unique
numeric addresses are stored, with IPv4 and IPv6 both retained when available
(the pinned order alternates IPv4 first, then IPv6, in resolver order) and both
IPv4 and IPv6 strings canonicalized via `inet_ntop`. A request must still name the
configured hostname (case-insensitively), but the Modbus TCP connection uses
the first pinned numeric address and never re-resolves the hostname per
request, preventing DNS rebinding. Additional pinned addresses are stored but
not currently used for connection failover. Restart/reload the gateway when
DNS changes for a hostname rule; configuration and pinned addresses are loaded
at startup (SIGHUP only reopens the log). For fixed devices, prefer static CIDR
rules so runtime traffic does not depend on DNS availability. Programmatic
requests that name a hostname without a pinned address fail closed.

## Lua automation

An optional Lua script can observe the gateway and adjust requests. Lua 5.1
through 5.4 and LuaJIT are supported.

```text
config automation
    option script '/etc/openmmg/automation.lua'
```

Lifecycle callbacks include `on_gateway_started`, `on_gateway_stopping`,
`on_mqtt_connected`, `on_mqtt_disconnected`, `on_request_accepted`,
`on_request_rejected`, `on_modbus_succeeded`, `on_modbus_failed`,
`on_internal_write`, and `on_timer`.

Request callbacks run in this order:

```text
on_before_request
on_before_read | on_before_write
on_before_<function>
Modbus operation
on_after_request
on_after_read | on_after_write
on_after_<function>
```

Before callbacks may change the address, count, or values in the request table,
or return `false, "reason"` to reject it. The gateway validates and filters the
changed request again. Endpoint, unit ID, function, and cookie remain under
gateway control. Addresses, counts, and values must be integers; multi-value
writes must provide exactly one value per requested register or coil. Rejection
reasons returned by script hooks are sanitized and truncated before being
logged or placed in an error reply.

Scripts may use `gateway.log()`, `gateway.now_ms()`, and
`gateway.submit_write_to(target, address, values)` for permitted auxiliary
work. `gateway.log()` messages are sanitized, truncated, and subject to both a
per-callback quota and a global automation rate limit of 256 lines or 64 KiB per
second. `gateway.now_ms()` returns a monotonic millisecond
timestamp suitable for TTL and duplicate-suppression checks, or `nil, reason`
if the monotonic clock is unavailable. Timestamps from `gateway.now_ms()` and
event `timestamp_ms` fields are integers on Lua 5.3/5.4 and doubles on Lua
5.1/5.2. Each Lua callback/hook chain has a bounded quota of accepted
`gateway.submit_write_to()` submissions; calls beyond the quota fail with
`nil, reason`.
`gateway.submit_write_to()` validates the request, applies the
configured filter rules, and queues an internal function-16 write on the normal
Modbus request queue with a timeout bounded by `max_request_timeout`; it returns
`true` once queued, or `nil, reason` on failure. It is asynchronous: it does
not wait for the Modbus operation, publish
MQTT replies, or trigger external-write/request/result callbacks. Outcomes are
delivered to `on_internal_write(event)` when defined: `event.name` is
`internal_write_succeeded` or `internal_write_failed`, and failures include
`event.reason`. Internal failures are also logged with rate limiting (internal
successes are not logged). Internal writes
are not retried automatically; a script can schedule retries from `on_timer`
using event timestamps and `gateway.now_ms()`, as in the inactivity-reset
example. The target argument is the bounded target descriptor provided in
request events (the 64 most recent target descriptors are kept).

Request and event tables include `cookie_text` as the exact decimal cookie
string (numeric cookies may lose precision on any Lua version once outside the
Lua integer range), `flags` for the wire flags, and for TCP requests the `ip`,
`port`, and `ip_type` fields. Rejected-request events do not include `target`.

`gateway.write_registers_to(...)` has been removed; migrate it to
`gateway.submit_write_to(target, address, values)`. The legacy
`gateway.read_registers(address, count)` and
`gateway.write_registers(address, values)` helpers remain available for now.
They perform blocking synchronous Modbus calls using the active request context
during before- and after-hooks and are deprecated for new scripts. They reuse
the request's pinned numeric address for hostname rules and never re-resolve
DNS. Their 5-second wall-clock budget per Lua callback is enforced in the Lua
instruction hook and after I/O; the gateway bounds the serial transport lock
wait and adjusts response timeouts to the remaining deadline, but an already
started `modbus_connect()` is not cancellable and can still exceed the budget
and block the main loop. They still block the main loop while executing. See
`examples/automation.lua.example` for
an inactivity-reset example and `examples/dedup.lua.example` for bounded
in-memory duplicate-command suppression. The dedup example is client-provided,
non-persistent state that is lost on restart; it rejects duplicates with an
error instead of replaying cached results, and clients remain responsible for
retries and idempotent operations.

Lua automation is a build-time option: pass `--enable-lua` to `configure`.
Configure probes pkg-config modules for Lua 5.1 through 5.4, LuaJIT (`luajit`),
and OpenWrt's `lua` module. Without `--enable-lua`, the gateway has no Lua
runtime dependency and refuses a configured automation script at startup. Only
the Lua `base`, restricted `string`, and `table` libraries are opened: `io`,
`os`, `package`, `math`, `coroutine`, `debug`, and dynamic script loading
(`load`, `loadfile`, `dofile`, Lua 5.1 `loadstring`, and `string.dump`) are
not available. Bytecode scripts are rejected (maximum script size 1 MiB);
automation scripts must be plain Lua source. `print`, `warn`, and
`collectgarbage` are disabled, as are the pattern functions `string.find`,
`string.match`, `string.gmatch`, `string.gsub`, and Lua 5.1 `string.gfind`,
`string.pack`/`packsize`/`unpack`, `table.move`/`foreach`/`foreachi`/
`maxn`/`getn`/`setn`/`pack`/`unpack`, and global `unpack` are disabled.
`string.rep` and `table.concat/insert/remove/sort` are bounded wrappers that
reject metatable-backed tables, oversized lengths/ranges, and outputs beyond
the memory limit. `table.sort` accepts only homogeneous string or number
elements (and an optional Lua comparator), rejects C functions (including
LuaJIT fast functions) and element metamethods, sorts an internal snapshot so
callbacks cannot mutate data after validation, and charges a proportional
comparison budget based on table size and longest string before invoking the
native sort. `string.rep`, `string.byte`/`char`/common transforms/format,
`tonumber`, `tostring` (primitives only), and table insert/remove/concat
shift/copy operations also charge proportional instruction/cost budgets, the
Lua allocator enforces a per-callback allocation budget, and queued automation
events are dispatched in bounded batches sharing one deadline with a shutdown
check. Each top-level script load or callback invocation has a
100,000-instruction budget checked in 1,000-instruction steps and a 5-second
wall-clock callback budget enforced from the instruction hook and after
execution; before-hook and after-hook chains each share one 5-second deadline,
32-line/8 KiB log quota, and 16-submission quota across the hooks in that
chain. All Lua `gateway.log` writes also share a 256-line/64 KiB per-second
global rate limit. The Lua state has a 1 MiB allocator limit. Exceeding a limit
aborts that callback/chain and logs the error; an after-hook rejection or
budget error stops the remaining hooks in that chain. `on_timer` fires at most once per
second after the previous timer callback finishes. `gateway.log` is sanitized
and truncated; `submit_write_to` cannot be called from `on_internal_write` and
reserves internal completion queue capacity before starting a worker. Target
descriptors fail closed instead of reusing IDs once the identifier range is
exhausted. Legacy synchronous helpers share the same submission and timeout
budgets, with the best-effort caveat for non-cancellable `modbus_connect()`
noted above. Hook rejection reasons and Lua error messages are sanitized and
truncated before logging or replying.

## Migration notes

Recent hardening intentionally makes previously accepted configurations and
protocols stricter:

- `clean_session=false` is rejected; use clean sessions (`true`/`1` or omit).
- Incoming request timeouts are limited by `max_request_timeout` (default `60`,
  valid range `1`–`999` seconds).
- `max_inflight_requests` must be in `1`–`256` (default `20`);
  configuration files are limited to 256 `config rule` sections and 64
  `config serial_gateway` sections.
- TCP rules require an explicit `port`.
- Rule hostnames must be real hostnames (legacy numeric IPv4 spellings such
  as hexadecimal or shorthand forms are rejected portably) and are
  resolved/pinned once per unique hostname during startup validation; startup
  fails if a hostname cannot be resolved or returns any scoped/link-local IPv6
  address. Restart or reload after DNS changes, and use `/32` or CIDR for
  numeric addresses and static devices.
- `tls_version` accepts `tlsv1.2` (default) and `tlsv1.3`; legacy TLS versions
  remain rejected.
- IPv4-mapped IPv6 CIDRs require prefix `/96` or longer; use IPv4 CIDR syntax
  for IPv4 networks.
- Serial gateway/rule IDs are restricted to ASCII letters, digits, `_`, `-`,
  `.` (plus `*` for rule wildcard); parity is exact lowercase `none`/`even`/`odd`.
- Numeric values and CIDR prefix lengths use canonical decimal notation (no
  `+`, whitespace, or leading zeros), except that list-formatting whitespace
  immediately after commas in register/port range lists is accepted; embedded
  NUL bytes in config files are rejected.
- `write_registers_to` was removed; migrate Lua scripts to
  `submit_write_to` and handle asynchronous results via `on_internal_write`.
- Lua pattern functions (`string.find/match/gmatch/gsub/gfind`),
  `string.pack/packsize/unpack`, `collectgarbage`, `print`, `warn`,
  `table.move`/`foreach`/`foreachi`/`maxn`/`getn`/`setn`/`pack`/`unpack`,
  global `unpack`, C-function (including LuaJIT fast-function) `table.sort`
  comparators and element `__lt` metamethods, and bytecode scripts are
  disabled.
- `config serial_gateway` `device` paths must be absolute.
- Numeric request fields must use canonical decimal notation (no leading zeros
  except `0`), matching the configuration parser.
- Error replies are never retained, and `VERIFY` mismatch errors omit the
  actual read-back value.
- Unit test suite now includes a separate `request_tests` binary.

## OpenWrt

The `openwrt/` directory contains the package recipe. It uses OpenWrt's
Autotools support, builds the daemon without its host-only CUnit suite, and
installs the binary, UCI configuration, and procd service. Its **Lua automation
support** package option adds the Lua package available in the SDK/feed and
passes `--enable-lua`: `liblua` (Lua 5.1) where present, otherwise `luajit2`,
or the older packages-feed `luajit`. The pinned Teltonika SDKs do not provide
Lua 5.4: RUT9 00.07.06.21 provides Lua 5.1 `liblua`, while RUT9M 00.07.24 and
TRB1 00.07.24.2 provide LuaJIT as `luajit2`. The automated Teltonika release
build leaves Lua automation disabled, and Lua-enabled OpenWrt/Teltonika
package builds are not exercised by the release workflow. Enabling the option
fails clearly if none of those Lua packages is present.

Copy the *contents* of `openwrt/` into an OpenWrt source tree under
`package/utils/open-modbusgateway`, select the package in `make menuconfig`,
and build it with:

```sh
mkdir -p package/utils/open-modbusgateway
cp -a /path/to/open-modbusgateway/openwrt/. package/utils/open-modbusgateway/
make package/open-modbusgateway/compile V=s
```
