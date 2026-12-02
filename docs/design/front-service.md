# 前置接口服务设计（S6.2）

角色：generator ／ 会话ID：ses_generator_6_2 ／ 父会话：ses_main_kms ／ 时间：2026-11-30

## 范围

在 `rest_server` / `sign_request` / `cert_registry` / `crl_publish` 上薄扩展，复用 mTLS、IP ACL、cert ACL、审计、会话池。不重写 HSM/CA 核心。

## 处理顺序

TLS 握手完成 → IP ACL 校验 → 请求解析 → cert ACL/op 授权 → 注册表打开 →（op6）CRL state 恢复 → 业务 dispatch → 审计记录 → 响应。拒绝路径不调用 C_Sign，不写敏感数据。

## S6.2 新增能力

- **CERT_REVOKE (op=5)**：仅 active 可吊销；原因码 RFC5280 0-6；并发同 serial 仅 1 成功；拒绝不写状态变更、不 C_Sign；成功后标记 CRL stale。
- **CRL_PUBLISH (op=6)**：显式触发；5 步事务（pending→签名→sha256→原子发布→finalized）；CRL 由 HSM C_Sign 签名；number 不复用；恢复规则按 spec-6。
- **CRL_GET (op=7)**：只读返回已发布 CRL DER（公开材料）。

## CRL state

sidecar `<cert_registry_path>.state.json`，0600，tmp+fsync+rename。字段：`crl_number,pending_crl_number,pending_crl_sha256,stale,last_this_update,last_next_update`。缺失新字段按默认值兼容读。

## 边界

OCSP 不实现。真实 HSM/真机行为为环境验证项，本机 stub 不声称真机验收。
