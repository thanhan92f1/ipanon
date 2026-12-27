# Plain Makefile alternative to CMake. Used by the release workflow to
# cross-compile with `zig cc`, e.g.
#   make CC="zig cc -target aarch64-linux-musl" ipanon
# Set EXE=.exe when building for Windows.

CC      ?= cc
CFLAGS  ?= -O2
WARN    ?= -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Wmissing-prototypes
LDFLAGS ?=
EXE     ?=

ALL_CFLAGS = -std=c99 $(WARN) $(CFLAGS) -Iinclude -Isrc

LIB_SRC  = src/aes128.c src/ipanon.c
TEXT_SRC = src/addrtext.c src/policy.c
HEADERS  = include/ipanon.h src/aes128.h src/addrtext.h src/policy.h

.PHONY: all check clean

all: ipanon$(EXE)

ipanon$(EXE): $(LIB_SRC) $(TEXT_SRC) src/main.c $(HEADERS)
	$(CC) $(ALL_CFLAGS) -o $@ $(LIB_SRC) $(TEXT_SRC) src/main.c $(LDFLAGS)

test_core$(EXE): $(LIB_SRC) tests/test_core.c tests/check.h $(HEADERS)
	$(CC) $(ALL_CFLAGS) -o $@ $(LIB_SRC) tests/test_core.c $(LDFLAGS)

test_text$(EXE): $(LIB_SRC) $(TEXT_SRC) tests/test_text.c tests/check.h $(HEADERS)
	$(CC) $(ALL_CFLAGS) -o $@ $(LIB_SRC) $(TEXT_SRC) tests/test_text.c $(LDFLAGS)

check: ipanon$(EXE) test_core$(EXE) test_text$(EXE)
	./test_core$(EXE)
	./test_text$(EXE)
	sh tests/cli_test.sh ./ipanon$(EXE) examples/access.log

clean:
	rm -f ipanon ipanon.exe test_core test_core.exe test_text test_text.exe
