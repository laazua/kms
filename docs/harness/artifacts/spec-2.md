# 规格：KMS 阶段 2 — PKCS#11 适配层与密钥管理闭环

角色：planner
会话ID：ses_planner_2_0
父会话：ses_main_kms
时间：2026-11-30

## 目标
建立可链接厂商 PKCS#11 库的适配层与 HSM 内密钥管理最小闭环，应用层永不接触私钥材料。

## 范围
- 包含：K2-01~10（厂商库接入与方言适配、会话池、密钥生成与属性校验、检索/禁用/销毁、签名解密统一委托、不可导出验证、内存保护、CK_RV 与清理、轮转、PIN 配置）
- 不包含：CA 签发/CRL/策略（阶段 3）、远程 mTLS 服务（阶段 4）、部署文档与全量审计清单（阶段 5）

## 交付物
按 3 个 sprint 拆分；源码与头文件落根目录 `src/`，单元测试落 `tests/unit/`，集成测试落 `tests/integration/`。每个 sprint 先写契约再 TDD 实现，交独立 evaluator 验收。

- S2.1 适配与会话（K2-01、K2-02）
  - 交付：厂商 PKCS#11 头文件与动态库接入、方言条件编译适配层；会话池（初始化/登录/获取/超时/耗尽可控错误）。
  - 预期路径：`src/pkcs11_adapter.{h,c}`、`src/session_pool.{h,c}`；`tests/unit/test_pkcs11_adapter.c`、`tests/unit/test_session_pool.c`、`tests/integration/test_session_pool.c`。
  - 接入要求：直接使用厂商头文件与动态库（非通用最小头），Makefile/CMake 明确头文件/库路径与运行时依赖；为不同厂商方言预留条件编译/适配层。
- S2.2 密钥生成与保护（K2-03、K2-04、K2-05、K2-06、K2-07、K2-08）
  - 交付：HSM 内生成 RSA/ECDSA 密钥对并校验 CKA 属性；密钥检索/禁用/销毁（仅元数据）；签名与解密统一经 PKCS#11；不可导出验证；密钥内存 mlock + 零化与越界/UAF/长度防护；CK_RV 全检查与错误路径完整清理。
  - 预期路径：`src/key_manager.{h,c}`、`src/crypto_ops.{h,c}`、`src/mem_guard.{h,c}`；`tests/unit/test_key_manager.c`、`tests/unit/test_crypto_ops.c`；`tests/integration/test_key_lifecycle.c`、`tests/integration/test_nonexportable.c`。
  - 本 sprint 涉及密钥，须附安全审计项（属性读回、导出尝试拒绝、零化检查、无会话/对象泄漏）。
- S2.3 轮转与 PIN（K2-09、K2-10）
  - 交付：子 CA 密钥轮转基本流程（旧密钥停用、新密钥生效）；PIN 配置获取（环境变量/受控文件/外部代理）。
  - 预期路径：`src/key_rotation.{h,c}`、`src/pin_provider.{h,c}`；`tests/unit/test_key_rotation.c`、`tests/unit/test_pin_provider.c`；`tests/integration/test_rotation.c`。
  - 本 sprint 涉及密钥，须附安全审计项（轮转原子性、源码无 PIN 字面量、审计日志脱敏）。

## 约束与安全铁律
- 私钥永不导出 HSM：强制 CKA_SENSITIVE=true、CKA_EXTRACTABLE=false，应用只持句柄与公钥/证书。
- 所有 PKCS#11 调用逐条检查 CK_RV；每条错误路径完整执行 C_CloseSession / C_DestroyObject / C_Finalize，无会话/对象句柄泄漏。
- 密钥相关内存 mlock 锁定、用后 explicit_bzero（或等价）零化；防缓冲区溢出、use-after-free、长度计算错误。
- PIN 不硬编码：仅经环境变量 / 受控文件 / 外部代理获取；审计日志不得记录私钥或 PIN。
- 会话池耗尽返回可控错误，不得崩溃；明确每线程/每请求会话、互斥与超时。
- 本阶段只做适配层与密钥闭环：不写函数级实现细节、不改 K2-01~10 状态（保持 todo）、不改 registry.md / tasks.md / sessions.log / evaluation*.md。

## 验收标准
- 每个 sprint 由独立 evaluator 验收 PASS（evaluation 标注评估者会话 ID），门禁为 evaluator PASS；FAIL 带证据回到 generator，最多 3 轮后升级人工。
- C 代码必须通过静态分析（clang-tidy / cppcheck）、ASan/UBSan，并达到约定覆盖率阈值。
- 涉及密钥的 sprint（S2.2、S2.3）必须附安全审计项，覆盖 kms-init.md 第五节：私钥不可导出验证、错误路径无会话/对象泄漏、密钥内存零化检查。
- 验收要点逐项对应 tasks.md：可链接厂商库、耗尽返回可控错误不崩溃、属性读回校验、句柄与标签操作正确、无私钥材料进入应用内存、导出测试脚本通过、零化检查、无泄漏、旧密钥停用/新密钥生效、源码无 PIN 字面量。
