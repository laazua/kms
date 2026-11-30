# CSR 解析与证书策略校验设计（S3.1 / C3-01~02）

角色：generator
会话ID：ses_generator_3_1
父会话：ses_main_kms
时间：2026-11-30

> 功能点：C3-01（PKCS#10 CSR 解析）、C3-02（Subject/SAN/KeyUsage/BasicConstraints 策略校验）。
> 本文只描述解析边界、策略格式与安全审计清单，不含签发实现。

## 1. 范围与归属

- 本 sprint 只做「解析 + 策略判定」：用 OpenSSL 3.5.8 解析 PKCS#10 CSR，提取公开字段并按策略文件校验；**不签名、不签发证书、不接触私钥**。
- 签名委托归 **S3.2 / C3-05**（OpenSSL ENGINE/provider 经 PKCS#11 由 HSM 内私钥完成签名），本 sprint 的接口与文档中无私钥入参/出参、无 `C_Sign` 调用。
- 与 `docs/design/ca-flow.md` 的密钥归属表一致：CSR 只含公钥、身份与自签名材料；CA/CRL/终端私钥均留在 HSM，不导出、不进入应用内存。
- mTLS 属阶段 4，本 sprint 不涉及远程服务与网络监听。

## 2. CSR 解析边界（`src/csr_parser.{h,c}`）

- **不自行实现 ASN.1 / X.509 解析**：PEM 走 `BIO_new_mem_buf` + `PEM_read_bio_X509_REQ`，DER 走 `d2i_X509_REQ`，扩展经 `X509_REQ_get_extensions` + `X509V3_EXT_d2i` 解码；本模块只做字段读取、复制与校验。
- 提取范围：Subject（C/O/OU/CN）、SAN（DNS/IP/EMAIL/URI，IP 保留原始字节）、KeyUsage（bit 0~8 映射为 `KMS_KU_*`）、BasicConstraints（`basic_ca` 0/1/-1、`basic_pathlen` 整数/-1）。
- 签名材料仅用于 `X509_REQ_verify(req, X509_REQ_get0_pubkey(req))` 的 CSR 自签名校验；校验失败返回 `KMS_CSR_ERR_VERIFY`，不用于任何签发。
- 输入边界：`buf` 非空、`0 < len <= KMS_CSR_MAX_INPUT`（1 MiB），格式仅 PEM/DER；空/超大/截断/非法字符/错误边界一律返回统一负错误码与非空可读信息，不崩溃。
- 字段边界：单字段 ≤ 256 字节、字段数 ≤ 48；字符串字段只接受可打印 ASCII，NUL、控制字节与非 ASCII 字节（含非法 UTF-8）在复制前拒绝，避免长度歧义与越界。
- 生命周期：所有 `X509_REQ` / `BIO` / `GENERAL_NAMES` / `ASN1_BIT_STRING` / `BASIC_CONSTRAINTS` / 扩展栈在成功与错误路径均释放；文件解析先 `kms_mem_lock` 锁定临时缓冲，解析后用 `kms_mem_unlock_zero` 零化解锁，再以 `volatile` 逐字节回读确认全零，最后 `free` 并置 NULL（测试用观测接口 `kms_csr_file_buffer_zeroized`）。

## 3. 策略文件格式与判定（`src/cert_policy.{h,c}`）

唯一测试夹具路径：`tests/fixtures/cert-policy.conf`（键值式，`#` 注释，`key=value` 逐行；正式配置归阶段 5 的 `config/`，本 sprint 不创建）。源码不硬编码任何策略值。

| 键 | 含义 | 判定 |
|---|---|---|
| `subject.allowed_c` / `_o` / `_ou` / `_cn` | 对应 Subject 字段允许值（逗号分隔） | 逐项精确匹配，不在列表即拒 |
| `san.allowed_types` | 允许的 SAN 类型（DNS/IP/EMAIL/URI） | 类型不在列表即拒 |
| `san.allowed_dns_suffix` | DNS 后缀白名单 | 等于或以 `.` 结尾匹配（大小写不敏感） |
| `san.allowed_ip` | IPv4 地址白名单 | 4 字节 IP 转点分十进制后精确匹配 |
| `ku.required` / `ku.forbidden` | 必需 / 禁止的 KeyUsage 位名 | 缺必需位或含禁止位即拒 |
| `bc.ca_allowed` | `true` / `false` | 与 CSR 的 CA 值冲突即拒 |
| `bc.pathlen_max` | pathLen 上限整数 | 声明的 pathLen 大于上限即拒 |

- 违规统一返回 `KMS_POLICY_ERR_VIOLATION`，错误信息指明字段与原因（如 `Subject.CN not in allowed list: evil.attacker.org`、`BasicConstraints.pathLen exceeds max: 1 > 0`），非空可读；合法返回 `KMS_POLICY_OK` 且错误信息为空。
- 策略文件不可读/空/行格式错误返回 `KMS_POLICY_ERR_IO` / `KMS_POLICY_ERR_FORMAT`；加载时校验键长、值长与条目数上限。
- 五类违规夹具：`csr_violation_subject.pem` / `_san.pem` / `_ku.pem` / `_ca.pem` / `_pathlen.pem`，与合法夹具共用同一策略文件，逐类隔离验证拒绝原因。

## 4. stub / 生产差异与环境验证项

- 本机口径：`KMS_TEST_STUB=1` → `-DKMS_TEST_STUB -Itests/stub`，CSR 测试链接 `-lcrypto`（libcrypto.so.3）；无厂商 PKCS#11 头文件/库与 SoftHSM，本 sprint 无 PKCS#11 调用，生产构建不因缺厂商库在本机判定 PASS/FAIL。
- 生产路径：`PKCS11_INC` / `PKCS11_LIB` 指向厂商头与动态库；本 sprint 解析与策略判定不依赖厂商库。
- 真机环境验证项（不构成本机 PASS/FAIL 条件）：① 带厂商库环境下重跑 `make build` 与全量测试；② S3.2 签发路径确认 `X509_REQ` 解析出的公开字段能正确进入证书模板，签名确由 HSM 完成；③ 真机性能基线替换本地 OpenSSL mock 数值；④ 真机审计日志实体输出（阶段 5）校验脱敏规则。

## 5. 安全审计清单（涉及证书必填，6 类）

| 条目 | 本 sprint 落点 | 验证方式 | 结论 |
|---|---|---|---|
| 私钥不出 HSM | 解析/校验接口无私私钥入参或出参；CSR 视图只含 Subject/SAN/KU/BC 公开字段；夹具只含公钥与身份信息 | `test_csr_parser.c` / `test_cert_policy.c` / `test_csr_policy.c` 的 C 断言只处理公开字段；夹具 `grep -l "PRIVATE KEY" tests/fixtures/*` 无匹配（对应验收项 1/2/6） | 符合；签名与私钥使用委托 S3.2 |
| CKA 属性不适用 | 本 sprint 不生成/检索/操作 HSM 密钥对象，无 `CKA_*` 读写；`CKA_SENSITIVE=true` / `CKA_EXTRACTABLE=false` 读回校验归 S3.2 与阶段 2 `key_manager.h` | 源码审查：`src/csr_parser.c` / `src/cert_policy.c` 无 `CKA_` 字面量、无 PKCS#11 调用（对应验收项 1/2/6） | 不适用，理由已记录 |
| CK_RV 不适用 | 本 sprint 无 PKCS#11 调用，仅 OpenSSL 解析与内存策略判定；错误码为 `KMS_CSR_*` / `KMS_POLICY_*`；阶段 2 逐条 CK_RV 检查口径在 S3.2 签名委托时沿用 | 源码审查：无 `C_GetAttributeValue` / `C_Sign` 等调用；负例断言返回统一负错误码（对应验收项 2/3） | 不适用，理由已记录 |
| 内存锁定与零化 | 文件解析临时缓冲经 `mem_guard` 的 `kms_mem_lock` / `kms_mem_unlock_zero` 锁定并零化，volatile 逐字节回读为 0；OpenSSL 对象成功/错误路径全释放；长度先校验再拷贝 | `test_file_parse_zeroization` 与集成 `check_valid/check_violation` 断言 `kms_csr_file_buffer_zeroized() == 1`；ASan/UBSan 报错数 0（对应验收项 3/5/6） | 符合 |
| PIN 不硬编码（不涉及） | 本 sprint 无 PIN 获取与登录，源码与夹具无口令字面量；复用阶段 2 `pin_provider` 口径 | 源码审查：新模块无 PIN / password 字面量，无登录调用（对应验收项 1/2） | 不涉及，理由已记录 |
| 审计脱敏 | 本 sprint 只落清单与验证方式：日志不记录 PIN、私钥、CSR 签名位串原文与完整 Subject 敏感值，只记文件名/句柄、违规字段名、结果码与时间戳 | 清单与验证方式见本表；审计日志实体输出属阶段 5（T5-06 / R4-05），不构成本 sprint 功能验收项（对应验收项 4） | 清单已落，实体输出归阶段 5 |

## 6. 性能基线

- `tests/unit/test_cert_policy.c` 用 `clock_gettime(CLOCK_MONOTONIC)` 对 N=1000 次「解析样例 CSR → 按策略文件校验（合法/违规各半）」循环计时，本机实测平均约 0.13 ms/次，阈值 < 1 ms/次。
- 该数值为本地 OpenSSL 内存路径测量，非真实 HSM 性能；真机基线替换列入第 4 节环境验证项。
