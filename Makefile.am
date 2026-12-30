SUBDIRS = src

if BUILD_TESTS
SUBDIRS += test
endif

.PHONY: integration-check coverage

if BUILD_LUA
integration-check: all
	$(MAKE) -C test integration-check
else
integration-check:
	@echo "Lua integration tests require ./configure --enable-lua"
	@false
endif

coverage:
	$(MAKE) clean
	$(MAKE) check CFLAGS='$(CFLAGS) -O0 --coverage'
	gcovr --root $(top_srcdir) --exclude 'test/' --txt coverage.txt

EXTRA_DIST = LICENSE README.md docs/images/timmy.svg \
    src/openmmg.conf.example \
    test/run_serial_gateway_integration.sh test/rtu_slave_sim.c \
    test/fuzz/Makefile test/fuzz/README.md test/fuzz/fuzz_config.c \
    test/fuzz/fuzz_iprange.c test/fuzz/fuzz_mqtt.c \
    test/fuzz/run_smoke.sh \
    test/fuzz/corpus/config/malformed test/fuzz/corpus/config/mqtt \
    test/fuzz/corpus/config/rules test/fuzz/corpus/config/serial_rule \
    test/fuzz/corpus/iprange/invalid_prefix \
    test/fuzz/corpus/iprange/ipv4_cidr test/fuzz/corpus/iprange/ipv6_cidr \
    test/fuzz/corpus/iprange/mapped_cidr \
    test/fuzz/corpus/mqtt/format0 test/fuzz/corpus/mqtt/format1 \
    test/fuzz/corpus/mqtt/invalid test/fuzz/corpus/mqtt/verify \
    test/fuzz/corpus/mqtt/write \
    examples/automation.lua.example examples/dedup.lua.example \
    openwrt/Config.in openwrt/Makefile openwrt/openmmg.config \
    openwrt/openmmg.init \
    scripts/build-teltonika-sdk-image \
    teltonika/Dockerfile teltonika/README.md teltonika/targets.sh \
    .github/workflows/build-teltonika-packages.yml \
    .github/workflows/ci.yml
