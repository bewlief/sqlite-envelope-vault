# SQLite Envelope Vault

SQLCipher 加密的 SQLite 数据库 + 独立密钥元数据文件（`vault.keys`）的存储库。
每个金库是两个文件：`aa.db` 与配套的 `aa.keys`，缺一不可。

设计与格式规范：

- [`docs/rust-vault-sqlcipher-envelope-design.md`](docs/rust-vault-sqlcipher-envelope-design.md) —— SQLCipher 架构方案 v1.1
- [`docs/specs/vault-keys-format-v1.md`](docs/specs/vault-keys-format-v1.md) —— 冻结的 `vault.keys` v1 字节格式

> **状态：可构建，全量测试通过。**
>
> 2026-12-13 实测：`bash scripts/check.sh --full` 全绿，
> `cargo test` 与 `cargo test --all-features` 各 **272 passed / 0 failed**
>（以 `scripts/check.sh --full` 的实时输出为准）。

## 命令行工具 `sev`

```text
sev -action=show   -db=<db> -password=<值> [--debug]
sev -action=create -db=<db> -password=<值> [-sql=@schema.sql] [-recovery=<码>]
sev -action=query  -db=<db> -password=<值> -sql=<语句|@文件> [-output=<结果.csv|.json>]
```

单横线与双横线等价（`-action` 与 `--action`）。`-help` 退出 **0**。
`-action=check` 已改名为 `show`，且 `show` **需要口令**（头部 MAC 要用 DB_KEY 验）。

完整契约——每个参数的必填性、`@` 前缀语义、输出 schema、退出码、披露边界——
见 [sev CLI 重构地图](docs/wayfinder/sev-cli-redesign.md) 与它的四张票。

**敏感信息的去向**：

- **本工具在任何情况下都不输出密钥材料。** `-reveal-keys` 与 DEK 指纹已删除；
  `UnlockedVault` 刻意不暴露 DB_KEY。
- 口令的任何形式都不输出，只允许长度与来源；哈希也禁止——
  哈希本身会变成离线爆破目标。
- 救灾码只走 stdout 且**只出现一次**，不进 `-output`，`--debug` 也不打印。
- `-output` 结果文件与金库文件一样按 0600 创建；多结果集写同一文件会被拒绝。

**退出码**：`0` 成功（含 `-help`） / `1` 用法错误 / `2` 认证失败 /
`3` 文件问题 / `4` SQL 失败。

## 构建、打包与测试

- 构建：`cargo build --bin sev` / `cargo build --release --bin sev`
- 安装：`cargo install --path . --bin sev`（`publish = false`，未发布）
- 质量门禁：`bash scripts/check.sh`（快档）/ `bash scripts/check.sh --full`（全档）
- 详见 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)（构建/打包）与
  [docs/TESTING.md](docs/TESTING.md)（测试层级与 CLI E2E）。

---

进度与待办见 [HANDOFF.md](HANDOFF.md)；阶段 6 欠账见 [docs/phase6-debts.md](docs/phase6-debts.md)。

验证结果与已知缺口见 [VERIFICATION.md](VERIFICATION.md)。