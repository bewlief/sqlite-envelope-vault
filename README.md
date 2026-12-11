# SQLite Envelope Vault

单文件信封加密 SQLite 存储加固库。设计与架构规范见 [design.md](design.md)。

> **状态：可构建，全量测试通过。**
>
> 2026-12-11 实测：`cargo test` 与 `cargo test --all-features` 各
> **137 passed / 0 failed**；`cargo fmt --check` clean；
> `cargo clippy --all-targets -- -D warnings` 与 `--all-features` 版本**各 0 错误**。
>
> 此前这里写着「重构进行中，尚不可构建」—— **那句话是错的**，已更正。

## 命令行工具 `sev`

```text
sev -action=check  -db=<db> -password=<值> [-reveal-keys] [--debug]
sev -action=create -db=<db> -password=<值> [-sql=@schema.sql] [-recovery=<码>]
sev -action=query  -db=<db> -password=<值> -sql=<语句|@文件> [-output=<结果.csv|.json>]
```

单横线与双横线等价（`-action` 与 `--action`）。`-help` 退出 **0**。

完整契约——每个参数的必填性、`@` 前缀语义、输出 schema、退出码、披露边界——
见 [sev CLI 重构地图](docs/wayfinder/sev-cli-redesign.md) 与它的四张票。

**敏感信息的去向**（这一条值得单独记住）：

- 完整 DEK **只**走 `-reveal-keys`，且走 **stderr**。走 stdout 会被
  `> result.csv` 混进数据文件，那是最难发现的泄漏。
- `--debug` 只给 DEK **指纹**（SHA-256 前 8 字节），且**只在 `check` 提供**。
- 口令的**任何形式**都不输出，只允许长度与来源。哈希也禁止——
  哈希本身会变成离线爆破目标。
- 救灾码只走 stdout 且**只出现一次**，不进 `-output`、`--debug` 也不打印。

**退出码**：`0` 成功（含 `-help`） / `1` 用法错误 / `2` 认证失败 /
`3` 文件问题 / `4` SQL 失败。

---

进度与待办见 [HANDOFF.md](HANDOFF.md)。

验证结果与已知缺口见 [VERIFICATION.md](VERIFICATION.md)。