SUBDIRS = src

if BUILD_TESTS
SUBDIRS += test
endif

.PHONY: integration-check coverage

if BUILD_LUA
integration-check: all
	$(top_srcdir)/test/run_serial_gateway_integration.sh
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
    examples/automation.lua.example examples/dedup.lua.example \
    openwrt/Config.in openwrt/Makefile openwrt/openmmg.config \
    openwrt/openmmg.init \
    openwrt/CONTROL/conffiles openwrt/CONTROL/control \
    openwrt/CONTROL/postinst openwrt/CONTROL/prerm \
    scripts/build-teltonika-sdk-image \
    teltonika/Dockerfile teltonika/README.md teltonika/targets.sh \
    .github/workflows/build-teltonika-packages.yml \
    .github/workflows/ci.yml
