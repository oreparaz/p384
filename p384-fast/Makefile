.DEFAULT_GOAL := all

P384_BACKEND ?= auto
ifeq ($(P384_BACKEND),compact)
P384_G_WINDOW ?= 5
CFLAGS ?= -Os
P384_FLAGS += -DP384_COMPACT_FIELD
ifeq ($(P384_COMPACT_LOOP),1)
P384_FLAGS += -DP384_COMPACT_LOOP
P384_LOOP_SUFFIX := -loop
endif
BUILD_DIR ?= build-compact-w$(P384_G_WINDOW)$(P384_LOOP_SUFFIX)
else
BUILD_DIR ?= build$(if $(filter portable,$(P384_BACKEND)),-portable)$(if $(P384_G_WINDOW),-w$(P384_G_WINDOW))
CFLAGS ?= -O3
endif
ifneq ($(P384_G_WINDOW),)
P384_FLAGS += -DP384_G_WINDOW=$(P384_G_WINDOW)
endif
WARN_CFLAGS := -std=c99 -Wall -Wextra -Wpedantic
RUNNER ?=
BENCH_ITERATIONS ?= 1000

ifeq ($(P384_LINUXARCH),32)
ARCH_FLAGS := -m32
endif

# Compile the matching assembly backend on supported compiler targets.
# P384_BACKEND=portable keeps the library entirely in C.
ifeq ($(P384_BACKEND),auto)
P384_DEFINES := $(shell $(CC) $(CPPFLAGS) $(CFLAGS) $(ARCH_FLAGS) -dM -E -x c /dev/null 2>/dev/null)
ifeq ($(filter P384_FORCE_32BIT,$(P384_DEFINES)),)
ifneq ($(filter __LP64__,$(P384_DEFINES)),)
ifneq ($(filter __APPLE__ __ELF__,$(P384_DEFINES)),)
ifneq ($(filter __AARCH64EL__,$(P384_DEFINES)),)
P384_ASM_ARCH := arm
else ifneq ($(filter __x86_64__,$(P384_DEFINES)),)
P384_ASM_ARCH := x86_att
endif
endif
endif
endif
endif
ifneq ($(P384_ASM_ARCH),)
P384_ASM_DIR := vendor/s2n/$(P384_ASM_ARCH)
P384_KERNELS := bignum_montmul_p384_alt bignum_montsqr_p384_alt \
                p384_montjdouble_alt p384_montjmixadd_alt
P384_ASM_OBJS := $(addprefix $(BUILD_DIR)/,$(addsuffix .o,$(P384_KERNELS)))
P384_FLAGS += -DP384_USE_ASM
endif
P384_OBJS := $(BUILD_DIR)/p384.o $(P384_ASM_OBJS)

.PHONY: all lib test test-functional demo stack clean precompute check-table bench bench-baseline

SOURCES := p384.c p384.h precomputed.inc sha384.inc field_compact.inc \
           vendor/fiat/p384_64.inc vendor/fiat/p384_32.inc

precompute:
	python3 script/precompute.py

check-table:
	python3 script/precompute.py --check

all: test

lib: $(BUILD_DIR)/libp384.a

$(BUILD_DIR)/libp384.a: $(P384_OBJS)
	$(AR) rcs $@ $(P384_OBJS)

test: test-functional stack

test-functional: $(BUILD_DIR)/demo $(BUILD_DIR)/p384_unittests $(BUILD_DIR)/p384_vectors $(BUILD_DIR)/p384_internal
	$(RUNNER) $(BUILD_DIR)/demo
	$(RUNNER) $(BUILD_DIR)/p384_unittests
	cd .. && $(RUNNER) $(abspath $(BUILD_DIR)/p384_vectors)
	$(RUNNER) $(BUILD_DIR)/p384_internal

bench: $(BUILD_DIR)/benchmark
	$(RUNNER) $< $(BENCH_ITERATIONS)

bench-baseline: $(BUILD_DIR)/benchmark-baseline
	$(RUNNER) $< $(BENCH_ITERATIONS)

$(BUILD_DIR)/benchmark: tests/benchmark.c tests/openssl_fixture.h $(P384_OBJS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(LDFLAGS) $< $(P384_OBJS) $(LDLIBS) -o $@

$(BUILD_DIR)/benchmark-baseline: tests/benchmark.c tests/openssl_fixture.h ../p384.c ../p384.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(LDFLAGS) $< ../p384.c $(LDLIBS) -o $@

demo: $(BUILD_DIR)/demo
	$(RUNNER) $<

stack: $(BUILD_DIR)/p384_stack
	$(RUNNER) $<

$(BUILD_DIR):
	mkdir -p $@

ifneq ($(P384_ASM_ARCH),)
$(BUILD_DIR)/%.o: $(P384_ASM_DIR)/%.S $(wildcard $(P384_ASM_DIR)/*.h) Makefile | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ARCH_FLAGS) -DS2N_BN_HIDE_SYMBOLS -c $< -o $@
endif

$(BUILD_DIR)/p384.o: $(SOURCES) Makefile | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(P384_FLAGS) -c $< -o $@

$(BUILD_DIR)/p384_instrumented.o: $(SOURCES) Makefile | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(P384_FLAGS) -finstrument-functions -c $< -o $@

$(BUILD_DIR)/demo: demo.c p384.h tests/openssl_fixture.h $(P384_OBJS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(LDFLAGS) $< $(P384_OBJS) $(LDLIBS) -o $@

$(BUILD_DIR)/p384_unittests: ../tests/test_api.c p384.h ../p384.h ../tests/openssl_fixture.h $(P384_OBJS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(LDFLAGS) $< $(P384_OBJS) $(LDLIBS) -o $@

$(BUILD_DIR)/p384_vectors: ../tests/test_vectors.c p384.h ../p384.h $(P384_OBJS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(LDFLAGS) $< $(P384_OBJS) $(LDLIBS) -o $@

$(BUILD_DIR)/p384_internal: tests/test_internal.c ../tests/digest_cases.h $(SOURCES) $(P384_ASM_OBJS) Makefile | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(P384_FLAGS) $(LDFLAGS) $< $(P384_ASM_OBJS) $(LDLIBS) -o $@

$(BUILD_DIR)/p384_stack: tests/test_stack.c p384.h tests/openssl_fixture.h $(BUILD_DIR)/p384_instrumented.o $(P384_ASM_OBJS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN_CFLAGS) $(ARCH_FLAGS) $(P384_FLAGS) $(LDFLAGS) $< $(BUILD_DIR)/p384_instrumented.o $(P384_ASM_OBJS) $(LDLIBS) -o $@

clean:
	$(RM) -r $(BUILD_DIR)
