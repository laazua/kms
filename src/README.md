# src/ — 具体代码实现目录

阶段 1 起，项目的 C 源码（`.c` / `.h`）与构建配置全部放在本目录；阶段 0 暂无业务代码。

所有项目操作通过根目录 `Makefile` 执行（`make check` / `make test` / `make build` / `make clean`），不直接调用 `tests/` 或 `docs/harness/checks/` 下的内部脚本。

测试与验收材料仍放在根目录 `tests/`，harness 产物放在 `docs/harness/artifacts/`。
