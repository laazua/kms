# Sprint 3.1：CSR 与策略校验

角色：generator
会话ID：ses_generator_3_1
父会话：ses_main_kms
时间：2026-11-30

> 功能点：C3-01（PKCS#10 CSR 解析）、C3-02（Subject/SAN/KeyUsage/BasicConstraints 策略校验）。本 sprint 只做解析与策略判定，不签发、不签名（签名委托归 S3.2 / C3-05）。

## 交付物

- `src/csr_parser.h` / `src/csr_parser.c`（C3-01）：PKCS#10 CSR 解析，复用 OpenSSL 3.5.8 的 `X509_REQ`/`PEM_read_bio_X509_REQ`/`d2i_X509_REQ` 解析 PEM 与 DER 样例 CSR，提取 Subject（CN/O/OU/C 等）、SAN（DNS/IP/email/URI）、KeyUsage、BasicConstraints（CA:TRUE/FALSE、pathLen）。输出为调用方分配的结构化视图（字段数量 + 逐项值/长度），不自行实现 ASN.1 / X.509 解析。签名材料仅用于 CSR 自签名校验（本 sprint 只判定解析成功与否，不用于签发）。
- `src/cert_policy.h` / `src/cert_policy.c`（C3-02）：加载策略文件并校验上述字段。策略项至少覆盖：允许的 Subject 字段取值/正则、允许的 SAN 域名后缀与类型、必需/禁止的 KeyUsage 位、BasicConstraints 的 CA 值与 pathLen 上限；违规返回统一错误码与可读错误信息（指明违规字段与原因）。接口不接收私钥材料，不产生证书或签名。
- `tests/fixtures/cert-policy.conf`（策略文件样例，冻结定稿为唯一路径：该文件本质是供单测/集成测试加载的测试夹具，与 CSR 夹具同放 `tests/fixtures/` 使加载路径唯一、可复现；`config/` 保留给阶段 5 正式配置，spec-3 亦要求 CSR 样例与违规夹具放 `tests/` 下）：键值式策略样例，含合法与违规 CSR 夹具所需条目，供单测/集成测试加载；源码不硬编码策略值。
- `tests/fixtures/`（或 `tests/unit/fixtures/`）：至少一个真实 PEM CSR 样例（含 Subject/SAN/KeyUsage/BasicConstraints 扩展）、对应 DER 样例、以及违规 CSR 与截断/空/超大字段畸形 CSR 夹具；CSR 夹具只含公钥与身份信息，不含任何私钥。
- `tests/unit/test_csr_parser.c`、`tests/unit/test_cert_policy.c`：C 单元测试，真实断言（断言失败即非零退出），不以 shell `grep` 充当功能单元测试；覆盖 PEM/DER 解析字段值、合法/违规判定、畸形输入负例与错误信息可读性。
- `tests/integration/test_csr_policy.c`：C 集成测试，真实 C 断言，覆盖「加载策略文件 → 解析 CSR → 合法/违规校验」跨模块协作。
- `Makefile`（实现阶段扩展，本轮不改）：沿用 `KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -I tests/stub` 映射与 `PKCS11_INC` / `PKCS11_LIB` 变量；将新增 `src/csr_parser.c` / `src/cert_policy.c` 纳入构建，并为 CSR 测试链接 `-lcrypto`（本机 libcrypto.so.3）。不引入第二套变量。
- `docs/design/cert-policy.md`（安全审计项，涉及证书必填）：CSR 解析边界与策略判定设计、策略文件格式说明、6 类安全审计条目及验证方式、stub/生产差异与真机环境验证项；明确说明签名委托归 S3.2，本 sprint 不接触私钥、不签发证书。
- 不改动 `registry.md` / `tasks.md` / `progress.md` / `sessions.log` / 任何 `evaluation*.md`，不把 C3-01~02 从 todo 移到 doing。

## 验收项（逐条可测）

> 本机环境口径（沿用 S2.1/S2.2/S2.3，主 Agent 已探查）：有 OpenSSL 3.5.8（`x509.h` / `pem.h`、`libcrypto.so.3`）与 `gcc` / `clang` / `clang-tidy` / `gcov` / `make`；无厂商 PKCS#11 头文件与库、无 SoftHSM。本 sprint 用 OpenSSL 解析 CSR 与构造结构，无 PKCS#11 调用、不签名签发，故不涉及厂商库链接。
> - 生产构建路径：Makefile 以 `PKCS11_INC` / `PKCS11_LIB` 指向厂商头文件与动态库；本 sprint 无 PKCS#11 调用，生产构建不因缺少厂商库而在本机判定 PASS/FAIL，列环境验证项。
> - stub 测试构建路径：`KMS_TEST_STUB=1` 追加 `-DKMS_TEST_STUB -I tests/stub`；CSR 测试链接 `-lcrypto`。测试仅验证解析与策略判定，不替代真机验签。
> - 构建与测试命令口径（唯一，本契约全文适用）：`make build KMS_TEST_STUB=1`；`make unit KMS_TEST_STUB=1`；`make integration KMS_TEST_STUB=1`；`make test KMS_TEST_STUB=1`。凡出现裸 `-DKMS_TEST_STUB`（安全硬指标、量化阈值中的静态分析 / ASan/UBSan / 覆盖率命令）均指 `KMS_TEST_STUB=1` 的编译期展开；分析命令只在同一 CFLAGS 上追加对应 flag 与 `-lcrypto`，不引入第二套变量。

1. PKCS#10 CSR 解析：用 OpenSSL 解析真实 PEM/DER CSR 样例，提取 Subject / SAN / KeyUsage / BasicConstraints — 验证方式：`tests/unit/test_csr_parser.c` 加载 `tests/fixtures/` 下真实 PEM 与 DER CSR，分别断言 CN/O/OU/C、SAN 的 DNS/IP 条目、KeyUsage 位、BasicConstraints 的 CA 值与 pathLen 与夹具预期值逐项一致；PEM 与 DER 两条路径均覆盖；解析成功返回 0。对应 C3-01。
2. 策略校验：Subject / SAN / KeyUsage / BasicConstraints 按策略文件校验，合法 CSR 通过、违规 CSR 被拒绝且错误信息可读 — 验证方式：`tests/unit/test_cert_policy.c` 加载 `tests/fixtures/cert-policy.conf` 样例后，对合法 CSR 断言校验通过；对每一类违规（Subject 不在允许列表、SAN 后缀/类型不允许、KeyUsage 缺少必需位或含禁止位、CA:TRUE 但策略禁止、pathLen 超限）断言返回拒绝错误码且错误信息含具体违规字段名与原因（非空、可读）；违规 CSR 拒绝率 = 100%（见量化阈值）。对应 C3-02。
3. 恶意/畸形 CSR 不崩溃：空 CSR、截断 DER、超大长度字段、非法 UTF-8/嵌入 NUL 的 Subject、错误 PEM 边界等负例在 ASan/UBSan 下无报错，返回可控错误 — 验证方式：`tests/unit/test_csr_parser.c` 逐夹具断言返回统一错误码而非崩溃/越界；同一组负例在 `-fsanitize=address,undefined` 下运行时报错数 = 0；evaluator 核对负例集覆盖空/截断/超大/非法字符四类。
4. 安全审计项（涉及证书必填）：列出 6 类条目及验证方式 — 验证方式：`docs/design/cert-policy.md` 设「安全审计清单」小节，逐条列出条目、验证方式与结论（6 类见「安全硬指标」）；evaluator 核对文档存在、条目齐全，并与验收项 1/2/3/5/6 一一对应；文中须明确本 sprint 未签名，签名委托归 S3.2。
5. C 测试真实断言 + clang-tidy error 0 + ASan/UBSan 0 + 覆盖率 ≥ 80%（含 `-lcrypto`）— 验证方式：`make unit KMS_TEST_STUB=1` / `make integration KMS_TEST_STUB=1` 退出码 0，断言失败即非零退出；`clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` error 数 0；`-fsanitize=address,undefined` 运行报错数 0；`gcov` 汇总 `src/csr_parser.c` / `src/cert_policy.c` 行覆盖率 ≥ 80%（见「量化验收阈值」）。
6. 集成测试覆盖「加载策略 → 解析 CSR → 校验（合法/违规）」跨模块协作，真实 C 断言 — 验证方式：`tests/integration/test_csr_policy.c` 先加载策略文件 → 解析合法 CSR 并断言校验通过 → 解析违规 CSR 并断言被拒且错误信息可读 → 清理所有 OpenSSL 对象；断言每步返回值，退出码 0，无内存/句柄泄漏（同验收项 3 的 sanitizer 口径）。

## 安全硬指标（必填）

- 私钥不出 HSM：本 sprint 不接触私钥、不签发——CSR 只含公钥与身份/签名材料；解析与策略校验接口不设私钥材料入参/出参，不导出、不缓存任何私钥；`docs/design/cert-policy.md` 与 `docs/design/ca-flow.md` 的归属表一致。验证方式：接口声明审查（验收项 1/2/6 的 C 断言仅处理公开字段）+ evaluator 核对无私钥字段。签名委托归 S3.2 / C3-05。
- CKA 属性：不适用（本 sprint 不生成/检索/操作任何 HSM 密钥对象，无 CKA_* 读写）；CKA_SENSITIVE=true / CKA_EXTRACTABLE=false 的读回校验归 S3.2 签发路径与阶段 2 `key_manager.h`，`docs/design/cert-policy.md` 注明该不适用理由。
- mTLS：不适用（远程 mTLS 服务属阶段 4，spec-3 范围声明）。
- CK_RV：不适用——本 sprint 无 PKCS#11 调用（仅 OpenSSL 解析与策略判定）；理由写入 `docs/design/cert-policy.md`。阶段 2 适配层的 CK_RV 逐条检查口径在 S3.2 签名委托时继续沿用。
- 内存锁定与零化：CSR DER/PEM 解析缓冲、Subject/SAN 临时字段等敏感中间量用 `mem_guard` 的 `kms_mem_lock` / `kms_mem_unlock_zero`（复用 `kms_pkcs11_zeroize`）锁定并用后显式零化；所有 X509_REQ / BIO / 扩展对象在成功与错误路径均 `X509_REQ_free` / `BIO_free` 等完整释放；长度先校验再拷贝，防越界、UAF 与长度计算错误。验证方式：用后 volatile 逐字节读取为 0（C 断言，验收项 5/6），ASan/UBSan 报错数 = 0，valgrind 可选辅助。
- PIN 不硬编码：不涉及（本 sprint 无 PIN 获取与登录）；复用阶段 2 `pin_provider` 口径，不留任何口令字面量；理由写入 `docs/design/cert-policy.md`。
- 审计脱敏：安全审计清单定义「日志不记录 PIN、私钥、CSR 签名位串原文与完整 Subject 中的敏感身份值，只记录文件名/句柄、违规字段名、结果码与时间戳」；本 sprint 只落清单与验证方式，审计日志实体输出属阶段 5，不构成本 sprint 功能验收项。
- C 代码：静态分析 `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB`（error 数 0）；ASan/UBSan `gcc -fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -I tests/stub ... -lcrypto -o <test_bin> && ./<test_bin>`（报错数 0）；覆盖率 `gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub ... -lcrypto && ./<test_bin> && gcov src/csr_parser.c src/cert_policy.c`（行覆盖率 ≥ 80%，阈值见下）。

## 性能基线（必填）

- 基准命令：在 `tests/unit/test_cert_policy.c` 中用 `clock_gettime(CLOCK_MONOTONIC)` 对 N=1000 次「解析样例 CSR → 按策略文件校验（合法 + 违规各半）」循环计时，输出单次平均耗时（本地 OpenSSL 解析 + 内存策略判定，不涉及真实 HSM）。
- 基线：单次解析 + 校验平均耗时 < 1 ms（纯本地 OpenSSL / 内存路径，作为不劣化基线，与 S2.1/S2.2/S2.3 基线口径一致）。
- 阈值：平均 < 1 ms/次；超出判定性能回退，不予 PASS。注明该数值为本地 OpenSSL mock 测量，非真实 HSM 性能；真机基线替换列入 `docs/design/cert-policy.md` 的环境验证项。

## 量化验收阈值（必填）

- 行覆盖率 ≥ 80%：`gcc --coverage -O0 -g -DKMS_TEST_STUB -I tests/stub` 编译 + `-lcrypto` 链接 + 运行 C 单测 + `gcov` 汇总 `src/csr_parser.c` / `src/cert_policy.c`
- 违规 CSR 拒绝率 = 100%：每类违规（Subject / SAN / KeyUsage / BasicConstraints 含 pathLen）C 断言均返回拒绝码且错误信息可读（验收项 2）
- 畸形 CSR 无崩溃率 = 100%：空/截断/超大/非法字符负例在 ASan/UBSan 下报错数 = 0、返回可控错误（验收项 3）
- 解析字段准确率 = 100%：PEM/DER 样例的 Subject / SAN / KeyUsage / BasicConstraints 逐项与夹具预期一致（验收项 1）
- 敏感缓冲零化检查通过率 = 100%：解析缓冲用后 volatile 逐字节读取为 0，OpenSSL 对象全部释放（验收项 5/6）
- clang-tidy error 数 = 0；ASan/UBSan 报错数 = 0
- 性能：N=1000 次解析 + 校验平均 < 1 ms/次（见「性能基线」）
- stub 编译退出码 = 0（`make build KMS_TEST_STUB=1`）；stub C 单元测试退出码 = 0（`make unit KMS_TEST_STUB=1`）；stub C 集成测试退出码 = 0（`make integration KMS_TEST_STUB=1`）

## 依赖

- 阶段 2（K2-01~10 已 done）：`src/pkcs11_adapter.{h,c}`、`src/session_pool.{h,c}`、`src/key_manager.{h,c}`、`src/crypto_ops.{h,c}`、`src/mem_guard.{h,c}`、`src/key_rotation.{h,c}`、`src/pin_provider.{h,c}`、`tests/stub/pkcs11.{h,c}`、Makefile 的 `KMS_TEST_STUB=1` 映射与 `PKCS11_INC` / `PKCS11_LIB` 变量；本 sprint 复用 `mem_guard` 的锁定/零化能力，不重复造实现。
- 阶段 1 `docs/design/ca-flow.md`（A1-02）：CSR 信任传递与策略边界、密钥归属表；本 sprint 解析与判定不得引入私钥材料。
- 本机环境：OpenSSL 3.5.8（`x509.h` / `pem.h`、`libcrypto.so.3`），测试链接 `-lcrypto`；不自行实现 X.509 / ASN.1 解析。
- planner 规格 `docs/harness/artifacts/spec-3.md`（S3.1 / C3-01~02）与 `docs/harness/artifacts/tasks.md` 中 C3-01~02（保持 todo）。

## 约定

- generator：先写失败测试（红）→ 实现 `src/`（绿）→ 重构；不写 `evaluation*.md`、不自批 done、不改 C3-01~02 状态（保持 todo）、不改 `registry.md` / `tasks.md` / `progress.md` / `sessions.log`；不自行实现 X.509 解析、不签名、不签发（归 S3.2）；本契约已冻结，冻结信息见状态区。
- evaluator：由主 Agent 启动的独立 subagent（会话 `ses_independent_0_2`），只接收本契约 + 产物 + 测试输出，不接收 generator 自评；FAIL 带证据回到 generator，最多 3 轮后升级人工。
- 功能点转 done 后的 git 提交（AGENTS.md 第 6 节第 11 条）：由 evaluator 在同一轮内 `git add` 该功能产物与 `registry.md` / `tasks.md` 并 `git commit`，提交信息含功能点 ID 与 PASS 结论（如 `feat(C3-01): <结论> PASS`、`feat(C3-02): <结论> PASS`）；未完成提交不得视为该功能点闭环。
- 本机无真实厂商库：本 sprint 无 PKCS#11 调用，验收仅在本地 OpenSSL / stub 可测范围内判定；真机行为列环境验证项写入 `docs/design/cert-policy.md`，不构成本机 PASS/FAIL 条件。

## 状态

- 契约：已冻结
- 冻结人：generator / 冻结时间：2026-11-30 / evaluator 签字：ses_independent_0_2（2026-11-30）
- 验收：未开始
