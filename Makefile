API ?= 29
PROJECT ?= umi
OUTDIR ?= build
TARGET_DIR := src/targets/$(PROJECT)
TARGET_HEADER := $(TARGET_DIR)/target.h

ifeq ($(wildcard $(TARGET_HEADER)),)
$(error unknown PROJECT=$(PROJECT), missing $(TARGET_HEADER))
endif

# gl12.c is the self-contained exploit
GL12_SRCS := src/core/gl12.c

DEFAULT_GOAL := gl12

# --- NDK ---
NDK_ROOT ?= $(or $(ANDROID_NDK_HOME),$(ANDROID_NDK_ROOT),$(HOME)/android-ndk)
NDK_TOOLCHAIN ?= $(NDK_ROOT)/toolchains/llvm/prebuilt/$(NDK_HOST)
NDK_CC := $(NDK_TOOLCHAIN)/bin/aarch64-linux-android$(API)-clang

# 自动检测 host 平台
ifeq ($(OS),Windows_NT)
  NDK_HOST ?= windows-x86_64
else
  UNAME_S := $(shell uname -s)
  ifeq ($(UNAME_S),Linux)
    NDK_HOST ?= linux-x86_64
  else ifeq ($(UNAME_S),Darwin)
    NDK_HOST ?= darwin-x86_64
  endif
endif

COMMON_CFLAGS := -O2 -g0 -Wall -Wextra -Isrc
WARN_CFLAGS := -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function -Wno-unused-variable
PIE_CFLAGS := -fPIE -static $(COMMON_CFLAGS) $(WARN_CFLAGS)

TARGET := $(OUTDIR)/gl12-$(PROJECT)

.PHONY: all clean info list-targets

all: $(TARGET)

$(OUTDIR):
	mkdir -p $@

$(TARGET): $(GL12_SRCS) $(TARGET_HEADER) src/common.h src/target.h | $(OUTDIR)
	$(NDK_CC) $(PIE_CFLAGS) $(GL12_SRCS) -o $@ -pthread
	@echo "Built: $@"
	@ls -la $@

info:
	@echo "PROJECT    = $(PROJECT)"
	@echo "TARGET_DIR = $(TARGET_DIR)"
	@echo "NDK_ROOT   = $(NDK_ROOT)"
	@echo "NDK_CC     = $(NDK_CC)"
	@echo "TARGET     = $(TARGET)"
	@echo "GL12_SRCS  = $(GL12_SRCS)"

list-targets:
	@find src/targets -mindepth 2 -maxdepth 2 -name target.h -printf '%h\n' 2>/dev/null | sed 's#src/targets/##' | sort

clean:
	rm -rf build