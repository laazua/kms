# KMS 构建说明（T5-08）

角色：generator ／ 会话ID：ses_generator_5_2 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

> 关联：`docs/harness/artifacts/spec-5.md` T5-08、`docs/harness/artifacts/sprint-5.2.md`。**Makefile 为唯一操作入口**；不引入 CMake、meson 或第二套构建入口。

## 1. 构建入口（唯一）

所有构建/测试/验收操作通过根目录 `Makefile`：

| 目标 | 说明 |
|---|---|
| `make help` | 查看目标说明 |
| `make check` | harness 自检（结构/角色/功能点/证据/轮次） |
| `make build` | 编译 `src/*.c` 到 `target/*.o` |
| `make client` | 构建 mTLS 客户端示例（`target/mtls_client_demo`） |
| `make server` | 构建 mTLS 服务端示例（`target/kms_server`） |
| `make test` | 全部测试（unit + integration + regression） |
| `make unit` | 单元测试 |
| `make integration` | 集成测试 |
| `make regression` | 回归测试 |
| `make acceptance` | kms-init 7 项验收脚本，输出 `target/acceptance/acceptance-report.md` |
| `make clean` | 清理 `target/` 与根目录 `*.gcov/*.gcno/*.gcda` |

> 不要直接调用 `tests/run.sh` 或 `docs/harness/checks/*.sh`，它们是 Makefile 调用的内部脚本。

## 2. 构建输入（4 类）

| 类别 | 变量/输入 | 默认/说明 | stub 口径 | 生产口径 |
|---|---|---|---|---|
| 编译器 | `CC` | 默认 `gcc` | `gcc` 或 `clang` | 同左，按生产工具链固定 |
| 编译选项 | `CFLAGS`（由 `CFLAGS_BASE` 组装） | `-std=c11 -Wall -Wextra -Werror -pthread` | 追加 `-DKMS_TEST_STUB -I$(CURDIR)/tests/stub` | 不加 stub 宏；可追加生产优化/审计选项（需兼容策略） |
| Stub 开关 | `KMS_TEST_STUB` | 未设置为生产构建 | `KMS_TEST_STUB=1` | 不设置或置空 |
| PKCS#11 头文件/库 | `PKCS11_INC`、`PKCS11_LIB` | 可选 | 通常不需要（stub 提供头与实现） | `PKCS11_INC` 指向厂商头文件目录，`PKCS11_LIB` 指向厂商库链接参数 |

构建命令示例（环境变量名/路径占位，不含口令）：

```sh
# stub 验收
make clean && make build KMS_TEST_STUB=1

# 生产构建（路径按现场填写）
make clean && make build PKCS11_INC=/opt/vendor/include PKCS11_LIB='-L/opt/vendor/lib -lvendorpkcs11'

# 客户端/服务端示例（stub）
make clean && make client KMS_TEST_STUB=1
make server KMS_TEST_STUB=1
```

## 3. 构建输出（3 类）

| 类别 | 路径/产物 | 说明 |
|---|---|---|
| 目标文件 | `target/*.o` | `src/*.c` 编译产物，由 `make build` 生成 |
| 示例二进制 | `target/mtls_client_demo`、`target/kms_server` | `make client`/`make server` 生成 |
| 测试二进制 | `target/bin/<suite>_test_*` | stub 模式下 `tests/run.sh` 编译生成，`target/` 不提交 |
| 验收报告 | `target/acceptance/acceptance-report.md` | `make acceptance` 生成，含 7 项结果、时间戳、环境口径、Git HEAD、证据日志路径 |

> `target/` 为生成物目录，`make clean` 删除。

## 4. 库路径/头文件/运行时依赖

| 依赖 | 类型 | stub | 生产 |
|---|---|---|---|
| OpenSSL `libcrypto`、`libssl` | 链接库 + 头文件 | 必需（mTLS/签名验签） | 必需 |
| pthread | 系统库 | 必需 | 必需 |
| PKCS#11 头文件 | 编译期 | `tests/stub/` 提供 | `PKCS11_INC` 指向厂商头文件 |
| PKCS#11 动态库 | 运行期/链接期 | `tests/stub/pkcs11.c` 编译入测试 | `PKCS11_LIB` 指向厂商库；运行时 LD_LIBRARY_PATH 按现场配置 |
| SoftHSM/厂商 HSM | 运行期 | 不需要 | **环境验证项/未在本机验收** |

## 5. stub/生产差异

| 维度 | stub (`KMS_TEST_STUB=1`) | 生产 (`PKCS11_INC/PKCS11_LIB`) |
|---|---|---|
| PKCS#11 实现 | `tests/stub/pkcs11.c` 固定测试行为 | 厂商 PKCS#11 库 |
| 私钥运算 | 测试密钥在进程内模拟，不代表 HSM 隔离 | 私钥在 HSM 内，应用仅持句柄 |
| CKA 强制 | 断言口径可测 | 必须真机读回并复验 |
| 性能 | 本机内存延迟 | 真机基线重测，**环境验证项** |
| 验收结论 | 本机 stub PASS | 不代表真机已验收；需现场验证 |

## 6. 验收命令

```sh
make clean && make build KMS_TEST_STUB=1
make check
make test KMS_TEST_STUB=1
make acceptance KMS_TEST_STUB=1
make help
```

预期：上述命令退出码均为 0（本机 stub 口径）。真实 HSM/SoftHSM 真机行为为**环境验证项/未在本机验收**。

## 7. 常见构建问题

### 7.1 `pkcs11.h：没有那个文件或目录`

原因：默认 `make build` 走生产 PKCS#11 口径，未设置 `PKCS11_INC` 或该目录下没有 `pkcs11.h`。

处理：
1. 本机无厂商库时用 stub 口径：`make clean && make build KMS_TEST_STUB=1`。
2. 生产/SoftHSM 口径先定位头文件：`dnf provides '*/pkcs11.h'`（或发行版等价命令），安装提供标准 PKCS#11 头的包后设置 `PKCS11_INC`。
3. SoftHSM 常见情况：`softhsm` 包可能只含库（如 `/usr/lib64/softhsm/libsofthsm2.so`），不含 `pkcs11.h`；需另装头文件包。Rocky/Fedora 可选：

| 包 | `PKCS11_INC` 示例 |
|---|---|
| `p11-kit-devel` | `/usr/include/p11-kit-1/p11-kit` |
| `nss-util-devel` | `/usr/include/nss3` |
| `opencryptoki-devel` | `/usr/include/opencryptoki` |
| `yubihsm-shell-devel` | `/usr/include/pkcs11` |

安装后确认：`rpm -ql <包名> | grep pkcs11.h`。

### 7.2 `CKA_DISABLED` 未声明

原因：部分 PKCS#11 v2.x 头文件未定义 v3.0 属性 `CKA_DISABLED`。

处理：`src/pkcs11_adapter.h` 已包含兼容兜底（仅在未定义时定义 `CKA_DISABLED=0x00000230UL`）。若仍报错，确认构建包含的是仓库当前 `src/pkcs11_adapter.h`，且 `PKCS11_INC` 指向的头文件未以冲突方式定义该宏。

### 7.3 构建命令示例（SoftHSM + p11-kit 头）

```sh
sudo dnf install -y softhsm p11-kit-devel
make clean && make build \
  PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/softhsm/libsofthsm2.so
```

构建仅生成 `target/*.o` 和示例二进制（`make client`/`make server`）；测试/验收用 `make test KMS_TEST_STUB=1`、`make acceptance KMS_TEST_STUB=1`。真实 HSM 行为为**环境验证项/未在本机验收**。

服务端示例启动/使用见 `docs/ops/deployment.md` 第 8 节。

### 7.4 gcov 覆盖率产物路径

`gcov` 默认在当前工作目录生成 `*.gcov`。为避免污染项目根目录，后续覆盖率产物应生成到 `target/gcov/`（或 `target/` 下子目录），不要在根路径生成。

```sh
mkdir -p target/gcov
# 在干净构建目录编译/运行后，从 target/gcov 输出
(cd target/gcov && gcov -b -o ../../<objdir> ../../src/crl_publish.c)
```

`make clean` 会清理 `target/` 以及根目录残留的 `*.gcov/*.gcno/*.gcda`；`.gitignore` 已忽略 `*.gcov/*.gcno/*.gcda`。