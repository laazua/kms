# KMS Documentation / KMS 文档

**English** | [中文](#中文)

The user-facing guide is available in two languages and covers the same five topics:

- [English guide](./en.md)
- [中文指南](./zh.md)

Both cover:

1. Build dependencies
2. Deployment and runtime configuration (server + client, end-to-end)
3. Usage examples (server + client, every operation, request JSON fields and meaning)
4. Using the library without the front service (embedded C API, detailed)
5. Network deployment and security boundaries

> The guide describes the **current code**, including known limitations (the wire protocol is not HTTP, the example server is single-threaded, audit is not wired in the example, and `cert.policy.file` is not enforced by the example `ISSUE` path). See section 0.4 of either guide.

---

## 中文

面向使用者的统一指南有两种语言，内容一一对应：

- [English guide](./en.md)
- [中文指南](./zh.md)

两份指南都覆盖：

1. 编译依赖
2. 部署运行时配置（服务端 + 客户端，全流程）
3. 使用示例（服务端 + 客户端、全部操作、请求 JSON 字段及含义）
4. 不使用前置接口服务的嵌入式用法（C API，详尽）
5. 网络部署与安全边界

> 指南按**当前代码**编写，包含已知限制（wire 协议不是 HTTP、示例服务端单线程、示例未接审计、示例 `ISSUE` 不执行 `cert.policy.file` 等）。详见任一份指南的 0.4 节。

---

## Documentation map / 文档地图

| Audience / question | Read / 阅读 |
|---|---|
| I want to build, deploy, and call KMS | [`guide/zh.md`](./zh.md) or [`guide/en.md`](./en.md) |
| I want the architecture and trust model | [`../design/architecture.md`](../design/architecture.md) |
| I want the front-service design | [`../design/front-service.md`](../design/front-service.md) |
| I want build troubleshooting | [`../ops/build.md`](../ops/build.md) |
| I want deployment/operations deep dives | [`../ops/deployment.md`](../ops/deployment.md), [`../ops/operations.md`](../ops/operations.md) |
| I want the SoftHSM quick start | [`../ops/quickstart-server.md`](../ops/quickstart-server.md) |
| I want the security audit checklist | [`../security/audit-checklist.md`](../security/audit-checklist.md) |
| I want SoftHSM vs. real-HSM differences | [`../design/softhsm-vs-hsm.md`](../design/softhsm-vs-hsm.md) |
| I want the project/harness process | [`../harness/README.md`](../harness/README.md), [`../harness/process.md`](../harness/process.md) |
| I want the original initialization plan | [`../kms-init.md`](../kms-init.md) |

> `docs/design/`, `docs/ops/`, `docs/security/`, and `docs/harness/` are supplementary design/operations/process artifacts. Some of them retain sprint role/session headers; the guide is the canonical user-facing entry point.
