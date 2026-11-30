# 交接记录 2026-11-30（S3.1）

角色：generator ／ 会话ID：ses_generator_3_1 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

## 当前进度
- 阶段：3；sprint：S3.1（CSR 与策略校验，C3-01~02）
- 状态：C3-01~02 已按 AGENTS.md 第 6 节从 todo 移入 doing（`registry.md` 证据列 `—`，`tasks.md` doing 行注明当前动作），留待主 Agent 启动独立 evaluator 验收；未写 `evaluation*.md`、未改 `sessions.log`、未自批 done、未执行任何 git commit。
- 契约措辞修正：冻结后的 `sprint-3.1.md` 约定行残留「本契约当前为草稿，冻结与签字待主 Agent 确认」，已校正为「本契约已冻结，冻结信息见状态区」，与状态区「已冻结 / 冻结人 / evaluator 签字」一致；未改契约其他内容。
- 先行动作：状态变更后 `make check` 退出码 0（41 个功能点一致）；交付后重跑仍为 0。

## TDD 红 → 绿 → 重构（顺序与真实记录）
1. **红（先写失败测试）**：先生成真实 CSR 夹具与策略夹具（`tests/fixtures/`），再写 `tests/unit/test_csr_parser.c`、`tests/unit/test_cert_policy.c`、`tests/integration/test_csr_policy.c`（全部真实 C 断言，失败 `exit(1)`）。
   - `make unit KMS_TEST_STUB=1` → **退出码 2**，真实输出：`tests/unit/test_cert_policy.c:12:10: 致命错误：cert_policy.h：没有那个文件或目录` / `编译中断。`
   - `make integration KMS_TEST_STUB=1` → **退出码 2**，真实输出：`tests/integration/test_csr_policy.c:11:10: 致命错误：cert_policy.h：没有那个文件或目录`。
2. **绿（最小实现）**：新增 `src/csr_parser.{h,c}`（PEM/DER 解析 + Subject/SAN/KU/BC 提取 + 自签名校验 + 四类畸形可控拒绝 + 文件缓冲锁定/零化）与 `src/cert_policy.{h,c}`（键值策略加载 + 五类违规判定 + 可读错误信息），修改 `tests/run.sh` 纳入两个新模块并链接 `-lcrypto`。
   - 首轮绿：`make unit KMS_TEST_STUB=1` → **退出码 2**，真实输出 `implicit declaration of function 'write'`（测试缺 `<unistd.h>`）与 `mkstemp` 模板后缀非法（`XXXXXX.conf`）；修正后退出码 0。
   - 最终：`make unit KMS_TEST_STUB=1` → **退出码 0**；五类违规错误信息分别为 `Subject.CN not in allowed list: evil.attacker.org` / `SubjectAltName.DNS suffix not allowed: evil.attacker.org` / `KeyUsage forbidden bit set: keyCertSign` / `BasicConstraints.CA not allowed: TRUE` / `BasicConstraints.pathLen exceeds max: 1 > 0`；四类畸形返回 `rc=-1/-2/-4/-1`（空/截断/超大/非法字符），无崩溃。
   - `make integration KMS_TEST_STUB=1` → **退出码 0**（策略加载 → PEM/DER 合法 CSR 通过 → 五类违规被拒 → 缓冲零化，跨模块协作全过）。
3. **重构**：`clang-format -i` 规范化新增 C/H 与测试，`clang-format --dry-run --Werror` 退出码 0；覆盖率首轮 `csr_parser.c` 75.99%（低于单文件 80%）→ 追加字段数超限、无扩展 CSR、篡改签名、mlock 失败注入等错误路径夹具与单测（红→绿小循环）→ **81.72%**；`cert_policy.c` 86.92%，合计 84.26%；重跑全部自检通过（见下表）。

## 产物清单
- 新增：`src/csr_parser.h`、`src/csr_parser.c`、`src/cert_policy.h`、`src/cert_policy.c`
- 新增：`tests/unit/test_csr_parser.c`、`tests/unit/test_cert_policy.c`、`tests/integration/test_csr_policy.c`
- 新增：`tests/fixtures/`（11 个 CSR 夹具：`csr_valid.pem` / `csr_valid.der`、五类违规 `csr_violation_{subject,san,ku,ca,pathlen}.pem`、四类畸形 `csr_empty.pem` / `csr_truncated.der` / `csr_oversized.pem` / `csr_badchars.der`、错误路径 `csr_bigfields.pem` / `csr_noext.pem` / `csr_badsig.der`；夹具只含公钥与身份信息，无私钥）
- 新增：`tests/fixtures/cert-policy.conf`（冻结定稿的唯一策略夹具路径，未使用 `config/`）
- 新增：`docs/design/cert-policy.md`（解析边界、策略格式、stub/生产差异、6 类安全审计清单、性能基线；注明不签名、签名委托 S3.2）
- 新增：`docs/harness/artifacts/handoff-3.1.md`（本文档）
- 修改：`tests/run.sh`（C 测试源列表纳入 `csr_parser.c` / `cert_policy.c`，`LIBS` 增 `-lcrypto`；`KMS_TEST_STUB=1` 映射与 harness 三分支未变）
- 修改：`docs/harness/artifacts/sprint-3.1.md`（仅约定行草稿措辞校正为已冻结）、`tasks.md`、`registry.md`、`progress.md`（C3-01~02 移入 doing，当前动作与计数同步）
- 未改：`Makefile`（`wildcard src/*.c` 已自动纳入新模块，无需第二套变量）、`sessions.log`、任何 `evaluation*.md`、阶段 0/1/2 产物；未执行 git commit。

## 自检命令与真实结果（2026-11-30 实跑）
| 命令 | 结果 |
|---|---|
| `make build KMS_TEST_STUB=1` | 退出码 **0**；新增 `build/csr_parser.o`、`build/cert_policy.o` |
| `make unit KMS_TEST_STUB=1` | 退出码 **0**（CSR 解析 + 策略校验 + S2.x 既有单测全过） |
| `make integration KMS_TEST_STUB=1` | 退出码 **0**（`test_csr_policy` + 既有集成测试全过） |
| `make test KMS_TEST_STUB=1` | 退出码 **0** |
| `make check` | 退出码 **0**（harness/角色/功能点/证据/轮次全过，41 个功能点一致） |
| `clang-tidy src/*.c -- -I tests/stub -DKMS_TEST_STUB` | 退出码 0，`error:` **0** 行；`warning:` 42 行（沿用 S2.2/S2.3 的 clang-analyzer 对已做边界检查的 `snprintf`/`memcpy` 的 C11 Annex K 提示，非 error） |
| `clang-format --dry-run --Werror`（新增 C/H + 测试） | 退出码 **0** |
| ASan/UBSan（clang 21.1.8，`-fsanitize=address,undefined -fno-omit-frame-pointer -g -DKMS_TEST_STUB -Itests/stub -Isrc -lcrypto`，编译运行全部 unit + integration 测试二进制） | 全部退出码 **0**；`ERROR: AddressSanitizer` / `runtime error:` / `SUMMARY: AddressSanitizer` / `LeakSanitizer` **0** 行；四类畸形负例逐夹具返回可控错误且不崩溃 |
| 覆盖率（`gcc --coverage -O0 -g -DKMS_TEST_STUB -Itests/stub -Isrc`，逐个编译被测源为 .o 后链接运行全部测试，`gcov -o <objdir>`） | `src/csr_parser.c` **81.72%**（279 行）、`src/cert_policy.c` **86.92%**（237 行）、合计 **84.26%**（521 行），均 ≥ 80% |
| 性能（N=1000 解析+校验，`clock_gettime(CLOCK_MONOTONIC)`，合法/违规各半） | 平均 **0.152495 ms/次**（本地 OpenSSL 内存路径），< 1 ms 阈值；非真实 HSM 性能 |

**环境差异**：本机 gcc 14.3.1 的 Sanitizer 运行库缺失（同 S2.1/S2.2/S2.3 记录），ASan/UBSan 改用 clang 21.1.8 以相同标志重跑；覆盖率与其余命令仍按契约用 gcc。生产厂商库链接、真机验签与性能基线列入 `docs/design/cert-policy.md` 第 4 节环境验证项，本机不作为 PASS/FAIL 条件。

## 逐条对照 6 条验收项
1. CSR 解析：`test_csr_parser.c` 以真实 PEM/DER 夹具逐项断言 C/O/OU/CN、SAN DNS(2)/IP/EMAIL/URI、KU 位（digitalSignature|keyEncipherment）、BC（CA:FALSE、pathLen=0），并断言自签名校验通过、解析返回 `KMS_CSR_OK`；PEM/DER 两路径均覆盖。
2. 策略校验：`test_cert_policy.c` 加载唯一策略夹具后对合法 CSR 断言通过，对 Subject/SAN/KeyUsage/CA/pathLen 五类违规逐类断言 `KMS_POLICY_ERR_VIOLATION` 且错误信息含具体字段与可读原因；拒绝率 100%（5/5）。
3. 畸形不崩溃：`test_malformed_inputs` 对空/截断 DER/超大/嵌入 NUL 四类负例断言统一负错误码与非空错误；同一组在 ASan/UBSan 下报错数 0。
4. 安全审计清单：`docs/design/cert-policy.md` 第 5 节列 6 类条目、验证方式与结论，与验收项 1/2/3/5/6 对应；明确本 sprint 未签名、签名委托 S3.2。
5. C 断言 + clang-tidy + ASan/UBSan + 覆盖率：make unit/integration 退出码 0；clang-tidy error 0；ASan/UBSan 报错 0；两模块覆盖率 81.72% / 86.92%（合计 84.26%，≥80%）。
6. 集成测试：`test_csr_policy.c` 加载策略 → 解析 PEM 合法 CSR 并断言通过 → 解析五类违规并断言被拒且错误可读 → 同一策略下 DER 合法 CSR 通过；每步断言返回值，OpenSSL 对象内部释放，文件缓冲 volatile 回读为 0，退出码 0，无内存/句柄泄漏（ASan/UBSan 0 报错）。

## 待办 / 遗留问题
- 交主 Agent 启动独立 evaluator 验收 C3-01~02；PASS 后由 evaluator 按 AGENTS.md 第 6 节第 11 条在同一轮完成 `git add` + `git commit`（信息含功能点 ID 与 PASS 结论），generator 本轮未提交、未把 C3-01~02 移到 done。
- 真机厂商库构建、S3.2 签名委托路径、真机性能基线与阶段 5 审计日志实体输出均属后续范围，本机不测。
- clang-tidy 42 条 warning 均为 C11 Annex K 提示（含 S2.x 既有 19 条 + 本轮 23 条），非 error；若要零 warning 需按目标厂商工具链启用安全函数。
- `csr_bigfields.pem` 用 60 个 SAN DNS 项触发字段数上限（OpenSSL CLI 对 CN 有 64 字节限制，故不用超长 CN）；该夹具用于覆盖率错误路径，语义仍是「字段数超限可控拒绝」。
