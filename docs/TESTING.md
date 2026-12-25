# 测试与质量门禁

本文件描述本仓库的测试层级、`sev` CLI 的 E2E 测试与质量门禁。
构建/打包见 [DEVELOPMENT.md](DEVELOPMENT.md)。

## 1. 质量门禁（唯一事实来源：`scripts/check.sh`）

```bash
bash scripts/check.sh          # 快档：fmt + clippy×2 + doc（约 1 秒）
bash scripts/check.sh --full   # 全档：加 test×2 + demo + sev -help（2-4 分钟）
```

> ⚠️ **`vault-viewer` 客户端不在这些命令的覆盖范围内。**
> 根 `Cargo.toml` 设了 `default-members = ["."]`，所以在根目录跑
> `cargo test` / `cargo clippy` 都**只作用于信封加密库本身**。
>
> 这是有意的：客户端的改动不该有机会弄红库的 CI。代价是客户端有自己
> 一条门禁，改它之后要显式跑：
>
> ```bash
> cargo clippy -p vault-viewer --all-targets -- -D warnings
> cargo test   -p vault-viewer
> ```
>
> 共享 `target/` 由 workspace 保证，所以客户端不会重编 vendored OpenSSL。

- pre-commit 钩子只跑**快档**；安装：
  `ln -sf ../../scripts/pre-commit .git/hooks/pre-commit`。
- 工单关闭/发布前跑**全档**。
- **测试数字不要手抄进文档**：以 `scripts/check.sh --full` 的实时输出为准。
  最近一次（2026-12-25，macOS / rustc 1.99.1，本地 `cargo test`）：
  **286 passed / 0 failed**（含 3 个 doctest）。
  ⚠️ 这一轮**只在 macOS 本地跑过**。新增的只读路径尚未在 Linux CI 上验证；
  下方 §CI 与 `DEVELOPMENT.md` 里那条 275/275 绑定的是 2026-12-24 的
  run 51488857962，**不含本轮改动**，不能当作当前状态的证据。
- ⚠️ `cargo test` **默认包含 doctest**，所以给公开 API 加示例会直接增加
  门禁耗时。当前 `Vault::create` 那个端到端示例要跑 3 次 Argon2id
  （64 MiB / 轮），单它一条约 **7 秒**；`--full` 跑两轮 test 就是约 14 秒。
  加示例前请先掂量这笔开销，别把纯展示性的例子塞进门禁。

## 2. 测试层级

| 层级 | 文件 | 覆盖 |
|---|---|---|
| 格式/密码学 | `tests/keys_file_format.rs`、`keys_file_kdf.rs`、`keys_file_aead.rs`、`keys_file_mac.rs`、`keys_serialize_guard.rs` | A1–A14、KDF 边界、AAD、AEAD、HMAC、序列化写出前校验 |
| 属性 | `tests/keys_file_property.rs` | parse/serialize 不 panic、往返、畸形 keys 不解锁 |
| 原子更新 | `tests/keys_store_atomic.rs` | 写入/回读/rename/权限/陈旧临时文件清理 |
| 连接/身份 | `tests/db_connection.rs` | Raw Key、`vault_identity`、错误映射、Debug |
| 生命周期 | `tests/vault_lifecycle.rs`、`vault_rotation.rs`、`vault_instance_lock.rs` | create/unlock/轮换/锁/失败副作用 |
| 只读路径 | `tests/db_read_only.rs`、`vault_read_only.rs` | `READ_ONLY` 真的拦住写入与 DDL、只读不成身份/Raw Key 旁路、只读句柄拒绝凭据轮换且 `vault.keys` 字节不变、门禁不波及读写路径 |
| SQLCipher | `tests/sqlcipher_integration.rs`、`sqlcipher_sidecar_leak.rs` | cipher_version、plain sqlite、侧车明文 |
| CLI 契约 | `tests/sev_cli.rs`、`sev_cli_contract.rs` | create/退出码/弱口令/参数/披露/空格参数 |
| CLI 输出 | `tests/sev_cli_output.rs` | CSV/JSON schema、零行、无列 `[]`、路径身份、半成品提示、触发器、多结果集拒绝 |
| CLI show | `tests/sev_cli_show.rs` | 身份/结构、错误口令、截断库、check 拒绝 |
| 文档测试 | `src/recovery.rs`、`src/vault.rs` 的 `///` 示例 | 救灾码生成↔校验往返、规范化与拒绝路径、create/unlock 端到端 |

CLI 测试通过 `env!("CARGO_BIN_EXE_sev")` 驱动真实二进制；`cargo test`
会先构建它。

doctest 是**被执行的文档**：它写在公开 API 的 `///` 里，`cargo doc` 渲染、
`cargo test` 运行。单独跑：`cargo test --doc`。它已经抓到一个真实问题 ——
crate 根导出的 `VaultError` 是 `vault::VaultError`，而
`RecoveryKey::validate_bip39_24_words` 返回的是 `error::VaultError`，
两者同名不同型；写示例时才会撞上这个编译错误。

## 3. 运行方式

```bash
cargo test                         # 全量（默认特性）
cargo test --all-features          # 全量（含 keychain）
cargo test --test sev_cli_output   # 单个测试文件
cargo test --test sev_cli_output trigger_ddl -- --nocapture  # 单个用例
```

- 测试使用 `std::env::temp_dir()` 下的独立目录，不触碰真实用户金库。
- 口令用测试常量；脚本化手工验证时优先 `-password-stdin`，避免 argv 泄漏。
- 手工冒烟（一次性临时库）：

```bash
T=$(mktemp -d)
P='test password 123456'
cargo run --bin sev -- -action=create -db="$T/v.db" -password="$P" \
  -sql="CREATE TABLE t(x); INSERT INTO t VALUES ('canary');"
cargo run --bin sev -- -action=show -db="$T/v.db" -password="$P"
cargo run --bin sev -- -action=query -db="$T/v.db" -password="$P" \
  -sql="SELECT * FROM t" -output="$T/result.csv"
sqlite3 "$T/v.db" 'select 1'   # 应失败：file is not a database
```

## 4. 覆盖率与变异

```bash
cargo llvm-cov --all-features --summary-only   # 行覆盖率（stable）
cargo mutants --file src/keys_file.rs --file src/keys_store.rs \
  --file src/vault.rs --file src/db.rs -j 10   # 变异测试
```

- 分支覆盖率需要 nightly（`-Z coverage-options=branch`），stable 上不可用。
- 2026-12-13 的一次全量记录（review 修复前）：263 变异体，197 caught /
  12 missed / 8 timeout / 46 unviable，kill rate **94.25%**（不含 timeout）。
  review 修复后代码与测试又有变更，需在 HEAD 上重跑；具体数字以本地输出为准。
  剩余 missed 中多为等价变异，少数是 `verify_on_disk`/fsync 类故障注入缺口。
- 变异/覆盖率的完整结果不要手抄；以本地运行输出为准。

## 5. 已知测试缺口

- `verify_on_disk`、`sync_file`/`F_FULLFSYNC`、`sync_dir` 被禁用时，
  现有测试无法发现 —— 需要故障注入接缝（阶段 6）。
- 阶段 5 备份/恢复未实现，无对应测试。
- **Linux：测试套件已验证，但只到「测试套件」这一层。** 2026-12-24 的 CI
  run [51488857962](https://github.com/bewlief/sqlite-envelope-vault/actions/runs/51488857962)
  在 `ubuntu-latest` 上跑出 **275 passed / 0 failed**，与 macOS 本地结果一致。
  这修正了本文件此前「Linux 未验证」的说法。
- 但**不要**读成「Linux 的锁/同步语义验证过了」。三件事仍然没答：
  - `full_sync`（`F_FULLFSYNC`）是 `#[cfg(target_os = "macos")]`，在 Linux 上
    **根本不参与编译** —— 那条持久化路径在 CI 上零覆盖；
  - 崩溃一致性与故障注入仍未做（阶段 6），CI 也不做故障注入；
  - 所以「崩溃下锁/同步语义是否成立」这个问题，Linux 与 macOS 一样未答。
- **Windows 仍未验证**，且开发机没有 Windows target 可验。
- CI 已存在（`.github/workflows/ci.yml`），但**只跑 `ubuntu-latest`**：
  macOS 那两次 run 因 runner 始终分配不到而被取消（详见 workflow 内注释）。
  于是 macOS 上的门禁目前**仍只有本地手工证据**，没有自动化背书。

详见 [phase6-debts.md](phase6-debts.md)。
