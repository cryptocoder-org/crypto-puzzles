# Makefile for arm64-bsgs (Apple Silicon / ARM64 & portable 64-bit secp256k1 BSGS)
CC ?= clang
UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

CFLAGS := -O3 -std=c11 -Wall -Wextra -Werror
ifeq ($(UNAME_M),arm64)
  CFLAGS += -mcpu=native
else ifeq ($(UNAME_M),aarch64)
  CFLAGS += -mcpu=native
else
  CFLAGS += -march=native
endif

# Auto-detect Homebrew prefix on macOS
ifeq ($(UNAME_S),Darwin)
  BREW_PREFIX := $(shell brew --prefix 2>/dev/null || echo /opt/homebrew)
  CPPFLAGS += -I$(BREW_PREFIX)/include
  LDFLAGS  += -L$(BREW_PREFIX)/lib
endif

LIBS := -lsecp256k1 -lpthread
TARGET := arm64-bsgs

.PHONY: all selftest bench clean

all: $(TARGET)

$(TARGET): arm64_bsgs.c
	$(CC) $(CFLAGS) $(CPPFLAGS) arm64_bsgs.c $(LDFLAGS) $(LIBS) -o $(TARGET)

selftest: $(TARGET)
	./$(TARGET) --selftest

bench: $(TARGET)
	./$(TARGET) --bench

clean:
	rm -f $(TARGET)
