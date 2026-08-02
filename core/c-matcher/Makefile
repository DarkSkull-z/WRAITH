# Makefile for the WRAITH C matcher engine.
# Builds the shared library (libwraithmatch.so) and the CLI (wraith-match).
#
# No external dependencies: relies on libc only (POSIX regex, dirent).

CC      ?= cc
CFLAGS  ?= -std=c99 -Wall -Wextra -Wpedantic -O2 -g -fPIC
LDFLAGS ?=
PREFIX  ?= /usr/local
SRC     := src/wraith_match.c src/yaml.c src/main.c
OBJ     := $(SRC:src/%.c=build/%.o)
LIB_OBJ := src/wraith_match.c src/yaml.c
LIB_O   := $(LIB_OBJ:src/%.c=build/%.o)

ifeq ($(OS),Windows_NT)
LIB_NAME := wraithmatch.dll
else
LIB_NAME := libwraithmatch.so
endif

.PHONY: all clean test install

all: wraith-match $(LIB_NAME)

build:
	@mkdir -p build

build/%.o: src/%.c src/wraith_match.h src/yaml.h | build
	$(CC) $(CFLAGS) -c $< -o $@

wraith-match: $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDFLAGS)

$(LIB_NAME): $(LIB_O)
	$(CC) $(CFLAGS) -shared -o $@ $(LIB_O) $(LDFLAGS)

# Standalone unit tests (no framework, just asserts + main).
TEST_SRC := tests/test_match.c
test: build/test_match
	./build/test_match

build/test_match: $(LIB_OBJ) $(TEST_SRC) | build
	$(CC) $(CFLAGS) -DWM_TEST_MAIN -Isrc $(TEST_SRC) $(LIB_OBJ) -o $@ $(LDFLAGS) -lm

install: all
	install -d $(DESTDIR)$(PREFIX)/bin
	install -d $(DESTDIR)$(PREFIX)/lib
	install -d $(DESTDIR)$(PREFIX)/include
	install -m 0755 wraith-match $(DESTDIR)$(PREFIX)/bin/
	install -m 0755 $(LIB_NAME) $(DESTDIR)$(PREFIX)/lib/
	install -m 0644 src/wraith_match.h $(DESTDIR)$(PREFIX)/include/

clean:
	rm -rf build wraith-match $(LIB_NAME)
