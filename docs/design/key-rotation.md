# 轮转与 PIN 配置设计说明及安全审计清单（S2.3 / K2-09~10）

角色：generator ／ 会话ID：ses_generator_2_3 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

## 1. 模块与接口边界

| 模块 | 交付 | 私钥材料边界 |
|---|---|---|
| `src/key_rotation.{h,c}` | 子 CA 密钥轮转：检索旧密钥 → 生成新密钥 → 停用旧密钥 → 新句柄签名验证生效；失败回退 | 复用 `key_manager` 生成/检索/禁用/销毁与 `crypto_ops` 签名委托；对外只返回 `KmsRotationResult`（句柄、标签、状态），无私钥材料入参/出参；`KMS_KEY_META_PRIVATE_FIELD_COUNT == 0` |
| `src/pin_provider.{h,c}` | PIN 来源配置：环境变量 / 受控文件 / 外部代理，来源由配置显式选择 | 只输出 `KmsPinBuffer`（字节缓冲 + 长度 + 锁定标记）；缓冲经 `kms_mem_lock` 锁定、`kms_pin_release` 零化解锁；源码无 PIN 字面量 |
| `tests/stub/pkcs11.{h,c}` | 新增加密对象属性注入、按调用点 CK_RV 注入、SignInit 绑定模拟、`C_SetAttributeValue` 参数记录、签名拒绝计数 | 文件头标注「仅测试用、非生产适配」；生产构建不链接本文件 |

轮转函数签名为 `kms_key_rotate(session, algorithm, old_label, new_label, out_result)`；会话所有权归调用方
（会话池），轮转模块不打开/关闭会话、不调用 `C_Finalize`，因此不会误关共享会话。

## 2. 轮转状态机与原子性回退

```
检索旧密钥(必须未禁用)
   → 生成新密钥(key_manager 强制 CKA_SENSITIVE=true/CKA_EXTRACTABLE=false 并读回)
   → [失败注入点 A] 停用旧密钥 C_SetAttributeValue(CKA_DISABLED=CK_TRUE, 旧句柄)
   → [失败注入点 B] 用新句柄经 crypto_ops 签名验证生效
   → 提交：返回旧/新句柄与状态
```

- **注入点 A 失败**（`C_SetAttributeValue` 返回非 `CKR_OK`）：旧密钥从未停用，直接销毁新密钥对；
  旧密钥签名仍成功，无残留对象。
- **注入点 B 失败**（`C_Sign` 返回非 `CKR_OK`）：旧密钥已停用，回退先以 `C_SetAttributeValue(CKA_DISABLED=CK_FALSE)`
  重新启用旧密钥，再销毁新密钥对；旧密钥签名仍成功，无半停用中间态。
- **清理失败**：`C_DestroyObject` 注入失败时返回 `KMS_ROTATE_ERR_ROLLBACK`，旧密钥仍可用；残留新对象由调用方
  二次清理（测试断言二次清理后可归零）。所有临时元数据与签名缓冲用 `kms_mem_zeroize` 零化。
- 轮转后旧句柄保持存在但 `CKA_DISABLED=true`，`kms_crypto_sign` 用旧句柄签名 100% 被拒；新句柄签名成功。

## 3. PIN 三来源配置

| 来源 | 配置项 | 读取方式 |
|---|---|---|
| 环境变量 | `source=ENV`, `env_name` | `getenv` + 长度校验（与 `kms_pkcs11_read_pin_env` 同口径，但不硬编码 PIN） |
| 受控文件 | `source=FILE`, `file_path` | `fopen` 二进制读取最多 `KMS_PIN_MAX_LEN` 字节，多读一字节判超长，剥离单个行尾换行 |
| 外部代理 | `source=AGENT`, `agent_cb` + `agent_ctx` | 注入回调写入已锁定缓冲，单测用它验证读取路径 |

来源**由配置显式选择**，不做优先级推测；未知/禁用来源返回 `KMS_PIN_ERR_CONFIG`。缺失或空 PIN 返回
`KMS_PIN_ERR_NOT_FOUND`，超长返回 `KMS_PIN_ERR_TOO_LONG`，`mlock` 失败返回 `KMS_PIN_ERR_LOCK`，
代理失败返回 `KMS_PIN_ERR_SOURCE`，均不崩溃。三种来源的缓冲在 `kms_pin_acquire` 中锁定，
`kms_pin_release` 调用 `kms_mem_unlock_zero`（复用 `kms_pkcs11_zeroize`）后 volatile 逐字节为 0。
伪 PIN 只由测试通过环境变量 / 临时文件 / 回调注入，生产源码与配置无 PIN 字面量。

## 4. stub 与生产差异

| 维度 | stub（`KMS_TEST_STUB=1`） | 生产 |
|---|---|---|
| 头文件 / 实现 | `tests/stub/pkcs11.{h,c}`，标注「仅测试用、非生产适配」 | 厂商头 / 厂商动态库（`PKCS11_INC` / `PKCS11_LIB`） |
| 签名密钥绑定 | 生成密钥后 stub 自动把会话与私钥句柄绑定（模拟 `C_SignInit`），测试可显式重绑；禁用/销毁句柄签名返回 `CKR_KEY_HANDLE_INVALID` | 真实 `C_SignInit` 绑定密钥对象，HSM 拒绝已禁用/失效句柄 |
| CK_RV 注入 | 全局注入 + 按调用点注入（第 N 次调用） | 无注入，真实 CK_RV 由厂商库返回 |
| 调用记录 | 函数名序列 + `C_SetAttributeValue` 参数（`h=,t=,v=`）+ 签名拒绝计数 | 无，日志脱敏（见第 5 节） |
| 用途 | 验证轮转流程、CK_RV 全检查、回退一致性、PIN 来源与零化 | 真实密钥闭环 |

stub 只用于逻辑验证，绝不冒充生产适配。

## 5. 安全审计清单（契约验收项 6，6 类必填）

| # | 条目 | 验证方式 | 结论 |
|---|---|---|---|
| 1 | 私钥不出 HSM | `tests/unit/test_key_rotation.c`：新密钥由 `kms_key_generate` 生成并读回 `CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false`（直接 `C_GetAttributeValue` 断言）；`KMS_KEY_META_PRIVATE_FIELD_COUNT == 0`；轮转接口只返回句柄/标签/状态；对应验收项 1 | 本机 stub 路径通过（退出码 0） |
| 2 | CKA 属性 | 轮转前校验旧密钥未禁用；停用以 `C_SetAttributeValue(CKA_DISABLED=true, 旧句柄)` 实现并由 `kms_stub_setattr_log` 断言句柄与值；回退时断言写回 `CKA_DISABLED=false`；新对象禁用状态为 0；对应验收项 1/5 | 本机 stub 路径通过 |
| 3 | CK_RV 全检查与错误路径清理 | `test_ckrv_injection_matrix` 对 `C_GenerateKeyPair` / `C_GetAttributeValue`（按调用点注入）/ `C_SetAttributeValue` / `C_Sign` 逐个注入失败，断言统一错误码、旧密钥可用、新对象销毁、调用序列含清理；`C_DestroyObject` 失败断言 `KMS_ROTATE_ERR_ROLLBACK` 与二次清理；集成测试断言 `C_CloseSession` / `C_Finalize` 由会话池执行、无会话泄漏；evaluator 逐调用点核对检查覆盖率 100%；对应验收项 3/4/8 | 本机 stub 路径通过；真机逐调用点核对列为环境验证项 |
| 4 | 零化 | PIN 三来源用后 volatile 逐字节断言全 0；锁定失败注入返回可控错误；轮转临时签名缓冲与结果缓冲用 `kms_mem_zeroize` 零化；ASan/UBSan 报错 0；对应验收项 3/7 | 本机 clang 同标志 ASan/UBSan 通过（报错 0） |
| 5 | PIN 不硬编码 | 三来源均不写 PIN 字面量：环境变量经 `getenv`、受控文件由配置路径读取、外部代理由注入回调提供；`test_pin_provider.c` 用注入伪 PIN 验证三路径；`src/` 无 PIN 字面量；对应验收项 3 | 源码检查 + 单测通过 |
| 6 | 审计脱敏 | 清单定义：日志只记录句柄、标签（可脱敏）、算法、轮转结果与结果码，不记录 PIN、私钥、`CKA_VALUE` / `CKA_PRIVATE_EXPONENT`；本 sprint 只落清单与验证方式，实体审计日志属阶段 5（T5-06 / R4-05）；对应验收项 6 | 清单已落；实体输出为后续阶段边界 |

## 6. 真实 HSM 验证项（需有厂商库 / HSM，本机不作为 PASS 条件）

1. 用 `PKCS11_INC` / `PKCS11_LIB` 完整构建链接，确认新模块无未定义符号、厂商库可加载。
2. 真机执行轮转：确认 `C_GenerateKeyPair` 属性模板被厂商接受，`C_GetAttributeValue` 读回
   `CKA_SENSITIVE` / `CKA_EXTRACTABLE` 与模板一致。
3. 真机验证 `C_SetAttributeValue(CKA_DISABLED)` 对旧密钥生效后，以旧句柄调用 `C_SignInit` / `C_Sign`
   被拒、新句柄签名成功；确认拒绝码与 stub 的 `CKR_KEY_HANDLE_INVALID` 语义一致。
4. 真机逐调用点核对 `CK_RV` 检查覆盖率 100%，验证注入点 A/B 回退后旧密钥可用、无残留对象与会话泄漏。
5. 真机 PIN 三来源：环境变量 / 受控文件权限（仅属主可读）/ 外部代理通道，确认无 PIN 进入日志或 core dump。
6. 真机测量轮转 + 签名耗时，替换第 7 节 stub mock 基线。

## 7. 性能基线

`tests/unit/test_key_rotation.c` 用 `clock_gettime(CLOCK_MONOTONIC)` 对 N=1000 次
「生成新密钥 → 停用旧密钥 → 新密钥签名」循环计时，本机 stub mock 实测平均约 **0.0078 ms/次**，
阈值 < 1 ms/次。该数值为纯内存 stub 测量，不代表真实 HSM 性能；真机基线替换列入第 6 节环境验证项。
