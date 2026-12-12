CC      := cc
CFLAGS  := -std=c11 -O2 -Wall -Wextra -Werror=implicit-function-declaration -MMD -MP \
           -Iinclude -Isrc -Ithird_party/blake3 \
           -I/opt/homebrew/opt/openssl/include \
           -I/opt/homebrew/opt/libsodium/include \
           -I/opt/homebrew/opt/json-c/include

STATIC_LIBS := /opt/homebrew/opt/openssl/lib/libcrypto.a \
               /opt/homebrew/opt/libsodium/lib/libsodium.a \
               /opt/homebrew/opt/json-c/lib/libjson-c.a

LDFLAGS := $(STATIC_LIBS) -lpthread -lm \
           -framework SystemConfiguration \
           -framework CoreFoundation

BIN_DIR := bin
OBJ_DIR := build

CORE_SRCS := \
    third_party/blake3/blake3.c \
    src/common/log.c \
    src/common/buffer.c \
    src/common/address.c \
    src/config/config.c \
    src/event/loop.c \
    src/crypto/crypto_2022.c \
    src/protocol/ss2022_tcp.c \
    src/protocol/ss2022_udp.c \
    src/router/router.c \
    src/net/outbound.c \
    src/inbound/mixed.c \
    src/inbound/socks5.c \
    src/macos/sysproxy.c \
    src/tun/fakedns.c \
    src/tun/utun.c

CLI_SRCS := \
    src/cli/control.c \
    src/cli/main.c

CORE_OBJS := $(patsubst %.c,$(OBJ_DIR)/%.o,$(CORE_SRCS))
CLI_OBJS  := $(patsubst %.c,$(OBJ_DIR)/%.o,$(CLI_SRCS))
DEPS      := $(CORE_OBJS:.o=.d) $(CLI_OBJS:.o=.d) $(OBJ_DIR)/tests/ss2022_test_server.d $(OBJ_DIR)/tests/test_crypto_protocol.d

.PHONY: all test clean install

all: $(BIN_DIR)/ss2022 $(BIN_DIR)/ss2022-test-server $(BIN_DIR)/test_crypto_protocol

$(OBJ_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BIN_DIR)/ss2022: $(CORE_OBJS) $(CLI_OBJS)
	@mkdir -p $(BIN_DIR)
	$(CC) $(CFLAGS) $^ $(LDFLAGS) -o $@

$(BIN_DIR)/ss2022-test-server: $(CORE_OBJS) $(OBJ_DIR)/tests/ss2022_test_server.o
	@mkdir -p $(BIN_DIR)
	$(CC) $(CFLAGS) $^ $(LDFLAGS) -o $@

$(BIN_DIR)/test_crypto_protocol: $(CORE_OBJS) $(OBJ_DIR)/tests/test_crypto_protocol.o
	@mkdir -p $(BIN_DIR)
	$(CC) $(CFLAGS) $^ $(LDFLAGS) -o $@

test: all
	./$(BIN_DIR)/test_crypto_protocol
	./tests/run_e2e_tests.sh

clean:
	rm -rf $(OBJ_DIR) $(BIN_DIR)

install: $(BIN_DIR)/ss2022
	install -m 0755 $(BIN_DIR)/ss2022 /usr/local/bin/ss2022

-include $(DEPS)
