FUZZ_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
ROOT := $(abspath $(FUZZ_DIR)/../..)

FUZZ_CC ?= clang
FUZZ_SANITIZERS ?= address,undefined
FUZZ_CFLAGS ?= -g -O1 -fno-omit-frame-pointer
FUZZ_FLAGS ?= -fsanitize=fuzzer,$(FUZZ_SANITIZERS) -fno-sanitize-recover=all
FUZZ_CPPFLAGS ?= -D_GNU_SOURCE -I$(ROOT)/src -I$(ROOT)/test
FUZZ_MQTT_CPPFLAGS = $(FUZZ_CPPFLAGS) -DOPENMMG_FUZZ_HARNESS
FUZZ_LDFLAGS ?= -fsanitize=fuzzer,$(FUZZ_SANITIZERS) -pthread

FUZZ_TARGETS := fuzz_iprange fuzz_config fuzz_mqtt

.PHONY: all clean smoke

all: $(FUZZ_TARGETS)

fuzz_iprange: fuzz_iprange.c $(ROOT)/src/iprange.c \
		$(ROOT)/src/config_parser.c $(ROOT)/src/filters.c
	$(FUZZ_CC) $(FUZZ_CFLAGS) $(FUZZ_FLAGS) $(FUZZ_CPPFLAGS) \
		-o $@ fuzz_iprange.c $(ROOT)/src/iprange.c \
		$(ROOT)/src/config_parser.c $(ROOT)/src/filters.c $(FUZZ_LDFLAGS)

fuzz_config: fuzz_config.c $(ROOT)/src/config_parser.c \
		$(ROOT)/src/filters.c $(ROOT)/src/iprange.c
	$(FUZZ_CC) $(FUZZ_CFLAGS) $(FUZZ_FLAGS) $(FUZZ_CPPFLAGS) \
		-o $@ fuzz_config.c $(ROOT)/src/config_parser.c \
		$(ROOT)/src/filters.c $(ROOT)/src/iprange.c $(FUZZ_LDFLAGS)

fuzz_mqtt: fuzz_mqtt.c $(ROOT)/src/mqtt_client.c $(ROOT)/src/filters.c \
		$(ROOT)/src/iprange.c $(ROOT)/src/config_parser.c \
		$(ROOT)/src/log.c $(ROOT)/src/automation_stub.c \
		$(ROOT)/test/mqtt_test_helpers.c
	$(FUZZ_CC) $(FUZZ_CFLAGS) $(FUZZ_FLAGS) $(FUZZ_MQTT_CPPFLAGS) \
		-o $@ fuzz_mqtt.c $(ROOT)/src/mqtt_client.c \
		$(ROOT)/src/filters.c $(ROOT)/src/iprange.c \
		$(ROOT)/src/config_parser.c $(ROOT)/src/log.c \
		$(ROOT)/src/automation_stub.c \
		$(ROOT)/test/mqtt_test_helpers.c $(FUZZ_LDFLAGS)

smoke: all
	FUZZ_SECONDS=$(or $(FUZZ_SECONDS),10) \
		./run_smoke.sh

clean:
	rm -f $(FUZZ_TARGETS)
