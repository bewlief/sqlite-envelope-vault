# SQLite Envelope Vault

SQLCipher 加密的 SQLite 数据库 + 独立密钥元数据文件（`vault.keys`）的存储库。
每个金库是两个文件：`aa.db` 与配套的 `aa.keys`，缺一不可。

设计与格式规范：

- [`docs/rust-vault-sqlcipher-envelope-design.md`](docs/rust-vault-sqlcipher-envelope-design.md) —— SQLCipher 架构方案 v1.1
- [`docs/specs/vault-keys-format-v1.md`](docs/specs/vault-keys-format-v1.md) —— 冻结的 `vault.keys` v1 字节格式

> **状态：可构建，测试通过。**
>
> 2026-12-24 在 macOS（rustc 1.99.1）实测：`cargo fmt --check`、
> `cargo check --all-targets`、`cargo clippy --all-targets -- -D warnings`
> （含 `--all-features`）、`cargo doc --no-deps` 全部通过；
> `cargo test --no-fail-fast` **272 passed / 0 failed**。
>
> 未在本地复验的项见 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) 的「已知限制」
> 与 [SECURITY.md](SECURITY.md) 的范围说明。
> 测试数字以 `bash scripts/check.sh --full` 的实时输出为准，本文不手维护分解。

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

## 这个库**不**防什么

加密库的文档里，这一节比功能列表重要。以下不在保护范围内：

- **不防恶意或被篡改的可执行文件** —— 二进制被攻陷时，其中的密钥都不可信。
- **不防内存转储与冷启动攻击** —— 解锁期间 DB_KEY 必然在进程内存中。
  `Zeroizing` 保证的是「离开作用域时清零它拥有的缓冲区」，
  **不**保证密钥从未被拷贝到别处。
- **不提供硬件证明** —— 没有 TPM / Secure Enclave attestation。
- **不保证断电持久性在所有平台成立** —— Windows 上的文件与目录同步原语
  尚未实现与验证，相关路径显式返回 `Unsupported` 而非静默降级。
- **不是多用户/多租户方案** —— 面向单机单用户。

完整说明与漏洞报告方式见 [SECURITY.md](SECURITY.md)。

## 许可证与署名

- 本项目：**MIT**，见 [LICENSE](LICENSE)。
- 第三方组件：加密后端（SQLCipher / SQLite / OpenSSL / libtomcrypt）是
  **静态链接**进产物的，各自受自己的条款约束，清单与义务要点见
  [NOTICE](NOTICE)。依赖许可证策略见 [deny.toml](deny.toml)。

## 文档导航

| 文件 | 是什么 |
|---|---|
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | 构建、打包、发布前检查、已知限制 |
| [docs/TESTING.md](docs/TESTING.md) | 测试层级与 CLI E2E |
| [docs/specs/vault-keys-format-v1.md](docs/specs/vault-keys-format-v1.md) | 冻结的 `vault.keys` v1 字节格式 |
| [docs/phase6-debts.md](docs/phase6-debts.md) | 已记录但未完成的安全工作 |
| [SECURITY.md](SECURITY.md) | 漏洞报告方式与保护范围 |
| [HANDOFF.md](HANDOFF.md) | 进度与待办（工作文档） |
| [design.md](design.md) | ⚠️ **历史文档**：描述已删除的旧自定义 VFS 架构 |
| [VERIFICATION.md](VERIFICATION.md) | ⚠️ **历史文档**：旧架构的验证报告，不代表当前实现 |

---

进度与待办见 [HANDOFF.md](HANDOFF.md)；阶段 6 欠账见 [docs/phase6-debts.md](docs/phase6-debts.md)。