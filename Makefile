# 项目操作唯一入口（AGENTS.md 规定：不要直接调用内部脚本）
export KMS_HARNESS_TEST := 1
export KMS_TEST_STUB

CC ?= gcc

CFLAGS_BASE := -std=c11 -Wall -Wextra -Werror -pthread
ifeq ($(KMS_TEST_STUB),1)
CFLAGS_BASE += -DKMS_TEST_STUB -I$(CURDIR)/tests/stub
endif
ifdef PKCS11_INC
CFLAGS_BASE += -I$(PKCS11_INC)
endif
LDLIBS += -pthread -lssl -lcrypto
ifdef PKCS11_LIB
LDLIBS += $(PKCS11_LIB)
endif

SRC := $(wildcard src/*.c)
OBJ := $(patsubst src/%.c,target/%.o,$(SRC))
STUB_OBJ :=
ifeq ($(KMS_TEST_STUB),1)
STUB_SRC := tests/stub/pkcs11.c
STUB_OBJ := target/stub_pkcs11.o
endif
CLIENT_SRC := examples/mtls_client.c
CLIENT_BIN := target/mtls_client_demo
SERVER_SRC := examples/kms_server_main.c
SERVER_BIN := target/kms_server

.PHONY: all build client server test unit integration regression acceptance check clean help

all: check test

build: $(OBJ)

target/%.o: src/%.c
	@mkdir -p target
	$(CC) $(CFLAGS_BASE) -c $< -o $@

ifeq ($(KMS_TEST_STUB),1)
$(STUB_OBJ): $(STUB_SRC)
	@mkdir -p target
	$(CC) $(CFLAGS_BASE) -I$(CURDIR)/src -c $< -o $@
endif

client: $(OBJ) $(STUB_OBJ)
	@mkdir -p target
	$(CC) $(CFLAGS_BASE) -Isrc -Iexamples -DKMS_CLIENT_MAIN $(CLIENT_SRC) $(OBJ) $(STUB_OBJ) $(LDLIBS) -o $(CLIENT_BIN)

server: $(OBJ) $(STUB_OBJ)
	@mkdir -p target
	$(CC) $(CFLAGS_BASE) -Isrc -Iexamples $(SERVER_SRC) $(OBJ) $(STUB_OBJ) $(LDLIBS) -o $(SERVER_BIN)

test:
	@sh tests/run.sh all

unit:
	@sh tests/run.sh unit

integration:
	@sh tests/run.sh integration

regression:
	@sh tests/run.sh regression

acceptance:
	@sh tests/acceptance/acceptance.sh

check:
	@sh docs/harness/checks/harness-check.sh
	@sh docs/harness/checks/role-isolation-check.sh
	@sh docs/harness/checks/task-status.sh
	@sh docs/harness/checks/registry-check.sh
	@sh docs/harness/checks/evaluation-check.sh

clean:
	@rm -rf target
	@rm -f *.gcov *.gcno *.gcda

help:
	@printf '%s\n' \
	  'make all          结构自检 + 全部测试' \
	  'make check        harness 自检（结构/角色/功能点/证据/轮次）' \
	  'make test         全部测试（unit + integration + regression，C 测试需 KMS_TEST_STUB=1）' \
	  'make unit         单元测试' \
	  'make integration  集成测试' \
	  'make regression   回归测试' \
	  'make acceptance   kms-init 7项验收脚本（输出 target/acceptance/acceptance-report.md）' \
	  'make build        构建 src/ 源码（stub: KMS_TEST_STUB=1；生产: PKCS11_INC + PKCS11_LIB）' \
	  'make client       构建 mTLS 客户端示例（target/mtls_client_demo，需 PKCS11_INC/PKCS11_LIB 或 KMS_TEST_STUB=1）' \
	  'make server       构建 mTLS 服务端示例（target/kms_server，需 PKCS11_INC/PKCS11_LIB 或 KMS_TEST_STUB=1）' \
	  'make clean        清理构建产物'
