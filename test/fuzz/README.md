# Fuzz targets

These libFuzzer harnesses exercise the untrusted-input parsing paths:

- `fuzz_iprange` — IPv4/IPv6 CIDR parsing, range validation, and matching
- `fuzz_config` — configuration file parsing and rule construction
- `fuzz_mqtt` — MQTT request payload parsing and validation with mocked I/O

Build and run a short smoke pass with Clang:

```sh
make -C test/fuzz FUZZ_SECONDS=10 smoke
```

Run a target directly against its own corpus directory:

```sh
make -C test/fuzz
test/fuzz/fuzz_config test/fuzz/corpus/config \
    -max_total_time=60 -max_len=4096
```

The harnesses compile with `-fsanitize=fuzzer,address,undefined` by default.
Override `FUZZ_SANITIZERS` to add or change sanitizers, for example
`FUZZ_SANITIZERS=address,undefined` is the default and `memory` can be used
with a suitable MSan-instrumented toolchain.
