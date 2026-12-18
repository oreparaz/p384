.DEFAULT_GOAL := all

BUILD_DIR ?= build
CFLAGS ?= -Os -g
WARN_CFLAGS := -std=c99 -Wall -Wextra -Wpedantic
RUNNER ?=

ifeq ($(P384_LINUXARCH),32)
ARCH_FLAGS := -m32
endif

.PHONY: all lib test test-functional demo stack clean

all: test

lib: $(BUILD_DIR)/libp384.a

$(BUILD_DIR)/libp384.a: $(BUILD_DIR)/p384.o
	$(AR) rcs $@ $<

test: test-functional stack

test-functional: $(BUILD_DIR)/demo $(BUILD_DIR)/p384_unittests $(BUILD_DIR)/p384_vectors $(BUILD_DIR)/p384_internal
	$(RUNNER) $(BUILD_DIR)/demo
	$(RUNNER) $(BUILD_DIR)/p384_unittests
	$(RUNNER) $(BUILD_DIR)/p384_vectors
	$(RUNNER) $(BUILD_DIR)/p384_internal

demo: $(BUILD_DIR)/demo
	$(RUNNER) $<

stack: $(BUILD_DIR)/p384_stack
	$(RUNNER) $<

$(BUILD_DIR):
	mkdir -p $@

$(BUILD_DIR)/p384.o: p384.c p384.h Makefile | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) -c $< -o $@

$(BUILD_DIR)/p384_instrumented.o: p384.c p384.h Makefile | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) -finstrument-functions -c $< -o $@

$(BUILD_DIR)/demo: demo.c p384.h tests/openssl_fixture.h $(BUILD_DIR)/p384.o
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(LDFLAGS) $< $(BUILD_DIR)/p384.o $(LDLIBS) -o $@

$(BUILD_DIR)/p384_unittests: tests/test_api.c p384.h tests/openssl_fixture.h $(BUILD_DIR)/p384.o
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(LDFLAGS) $< $(BUILD_DIR)/p384.o $(LDLIBS) -o $@

$(BUILD_DIR)/p384_vectors: tests/test_vectors.c p384.h $(BUILD_DIR)/p384.o
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(LDFLAGS) $< $(BUILD_DIR)/p384.o $(LDLIBS) -o $@

$(BUILD_DIR)/p384_internal: tests/test_internal.c tests/digest_cases.h p384.c p384.h Makefile | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(LDFLAGS) $< $(LDLIBS) -o $@

$(BUILD_DIR)/p384_stack: tests/test_stack.c p384.h tests/openssl_fixture.h $(BUILD_DIR)/p384_instrumented.o
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(LDFLAGS) $< $(BUILD_DIR)/p384_instrumented.o $(LDLIBS) -o $@

clean:
	$(RM) -r $(BUILD_DIR)
