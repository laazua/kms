# 密钥管理设计说明与安全审计清单（S2.2 / K2-03~08）

角色：generator ／ 会话ID：ses_generator_2_2 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

## 1. 生产构建配置

生产路径只使用厂商头文件与厂商动态库，与 S2.1 口径一致：

```sh
make build PKCS11_INC=/path/to/vendor/include PKCS11_LIB=/path/to/vendor/libpkcs11.so
```

- `PKCS11_INC` / `PKCS11_LIB` 沿用 S2.1 的 Makefile 变量；生产构建**不得**定义 `KMS_TEST_STUB`，
  不得包含 `tests/stub/pkcs11.h`，不得链接 `tests/stub/pkcs11.c`。
- 本机无厂商头、无 SoftHSM、无厂商库：生产链接列为下方「真实 HSM 验证项」，不作为本机 PASS 条件；
  本机可测路径为 `make build/unit/integration/test KMS_TEST_STUB=1`。
- 厂商头文件名不同（如 `cryptoki.h`）时用 `-DKMS_PKCS11_VENDOR_HEADER='"cryptoki.h"'` 覆盖。

## 2. 模块与接口边界

| 模块 | 交付 | 私钥材料边界 |
|---|---|---|
| `src/key_manager.{h,c}` | HSM 内 RSA/ECDSA 生成、CKA 属性读回、按标签/句柄检索、禁用、销毁、导出拒绝 | 对外只返回 `KmsKeyMeta`（句柄、标签、算法、密钥类型、公钥字节），无私钥入参/出参 |
| `src/crypto_ops.{h,c}` | `C_Sign` / `C_Decrypt` 统一委托 HSM | 接口只接收密钥句柄与数据/输出缓冲，私钥仅以句柄出现 |
| `src/mem_guard.{h,c}` | 临时材料 `mlock` + `explicit_bzero` 等价零化（复用 `kms_pkcs11_zeroize`） | 长度先校验后拷贝，拒绝越界/UAF/长度错误 |
| `tests/stub/pkcs11.{h,c}` | 可控 CK_RV 注入、敏感属性拒绝注入、调用序列与对象计数 | 文件头明确「仅测试用、非生产适配」 |

生成时强制写入 `CKA_SENSITIVE=true`、`CKA_EXTRACTABLE=false`，并在返回前用 `C_GetAttributeValue`
读回校验；属性不匹配或任一 `CK_RV` 失败时销毁已创建的公钥/私钥对象、零化临时缓冲，返回统一负错误码。
禁用通过 `C_SetAttributeValue` 将 `CKA_DISABLED` 置 `CK_TRUE`，禁用后按标签检索不再返回可用句柄，
按句柄检索仍可读回并标记 `disabled`。销毁同时处理私钥与其关联公钥对象。

## 3. stub 与生产的差异

| 维度 | stub（`KMS_TEST_STUB=1`） | 生产 |
|---|---|---|
| 头文件 / 实现 | `tests/stub/pkcs11.{h,c}`，标注「仅测试用、非生产适配」 | 厂商头 / 厂商动态库 |
| 密钥对象 | 内存中的模拟对象表，句柄为递增整数 | 厂商 token 上的真实对象句柄 |
| 属性读回 | 按模板值读回；`CKA_VALUE` / `CKA_PRIVATE_EXPONENT` 对私钥返回 `CKR_ATTRIBUTE_SENSITIVE` | HSM 强制敏感属性保护 |
| 签名/解密 | 预置字节序列，纯内存路径 | HSM 内部运算，私钥不出卡 |
| 用途 | 验证逻辑、CK_RV 逐条检查、属性读回、导出拒绝、零化与错误路径清理 | 真实密钥闭环 |

stub 只用于逻辑验证，绝不冒充生产适配。

## 4. 安全审计清单（契约验收项 7，6 类必填）

| # | 条目 | 验证方式 | 结论 |
|---|---|---|---|
| 1 | 私钥不出 HSM | `tests/integration/test_nonexportable.c`：对 RSA/ECDSA 私钥的 `CKA_VALUE` / `CKA_PRIVATE_EXPONENT` 导出尝试 100% 被拒（`CKR_ATTRIBUTE_SENSITIVE` / `CKR_ATTRIBUTE_TYPE_INVALID`），应用缓冲逐字节为 0；`KMS_KEY_META_PRIVATE_FIELD_COUNT == 0` 断言元数据无私钥字段；对应验收项 1/4 | 本机 stub 路径通过（退出码 0） |
| 2 | CKA 属性 | `tests/unit/test_key_manager.c`：生成后读回 `CKA_SENSITIVE=true`、`CKA_EXTRACTABLE=false`、密钥类型与标签；注入类型不匹配时返回 `KMS_KEY_ERR_ATTR` 并销毁两个对象；对应验收项 1/2 | 本机 stub 路径通过 |
| 3 | CK_RV 全检查与错误路径清理 | `tests/unit/test_key_manager.c`、`tests/integration/test_key_lifecycle.c`：对每个新增 PKCS#11 调用注入失败 CK_RV，断言统一错误码 + `C_DestroyObject` / `C_FindObjectsFinal` / `C_CloseSession` / `C_Finalize` 调用序列，未销毁对象计数与未关闭会话计数归零；对应验收项 6/9 | 本机 stub 路径通过；真机逐调用点核对列为环境验证项 |
| 4 | 内存锁定与零化 | `tests/unit/test_mem_guard.c`：`mlock` 成功路径、失败注入返回 `KMS_MEM_ERR_LOCK`、零化后 volatile 逐字节为 0；越界/UAF/长度错误在 ASan/UBSan 下报错 0、退出码 0；对应验收项 5/8 | 本机 clang 同标志 ASan/UBSan 通过（报错 0） |
| 5 | PIN 不硬编码 | 复用 S2.1 `kms_pkcs11_read_pin_env`（仅 `getenv`），本 sprint 不新增 PIN 读取实现；生产源码无 PIN 字面量，单测用环境变量注入伪 PIN 验证；池内副本 `kms_pkcs11_zeroize` 用后清零 | 源码检查与 S2.1 单测通过 |
| 6 | 审计脱敏 | 清单定义：日志只记录句柄、标签（可脱敏）、算法与结果码，不记录 PIN、私钥、`CKA_VALUE` / `CKA_PRIVATE_EXPONENT`；本 sprint 只落清单，实体审计日志属阶段 5（T5-06 / R4-05） | 清单已落；实体输出为后续阶段边界 |

## 5. 真实 HSM 验证项（需在有厂商库 / HSM 的环境执行，本机不作为 PASS 条件）

1. 用 `PKCS11_INC` / `PKCS11_LIB` 完整构建链接，确认无未定义符号、厂商库可加载。
2. 真机生成 RSA/ECDSA 密钥对，读回 `CKA_SENSITIVE` / `CKA_EXTRACTABLE` 确认与模板一致；核实厂商对
   `CKA_VALUE` / `CKA_PRIVATE_EXPONENT` 的拒绝码是 `CKR_ATTRIBUTE_SENSITIVE` 还是 `CKR_ATTRIBUTE_TYPE_INVALID`。
3. 真机签名/解密（含缓冲区不足与错误句柄）与本机 stub 委托路径对齐，确认私钥从未出现在应用内存。
4. 真机逐调用点核对 CK_RV 检查覆盖率 100%，并验证错误路径无会话/对象泄漏。
5. 真机测量签名+解密耗时，替换本文档第 6 节的 stub mock 基线。

## 6. 性能基线

`tests/unit/test_crypto_ops.c` 用 `clock_gettime(CLOCK_MONOTONIC)` 对 N=10000 次
`C_Sign` + `C_Decrypt` 循环计时，本机 stub mock 平均约 **0.00015 ms/次**（ASan 路径约 0.0005 ms/次），
阈值 < 1 ms/次。该数值为纯内存 stub 测量，不代表真实 HSM 性能；真机基线替换列入第 5 节环境验证项。
