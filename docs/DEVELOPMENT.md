# 开发、构建与打包（`sev`）

本文件描述 `sev` 二进制的构建、安装与发布前检查。测试流程见
[TESTING.md](TESTING.md)；阶段 6 欠账见 [phase6-debts.md](phase6-debts.md)。

`vault-viewer` 客户端是**另一个 crate**（`vault-viewer/`），不在本文件范围内；
它开发过程中遇到的问题、根因与修法见
[vault-viewer-issues.md](vault-viewer-issues.md)。

所有命令都在仓库根执行。

## 1. 环境

- **平台**：当前支持 macOS/Unix。非 Unix 上 `flock`、文件同步与目录同步
  会显式返回 `Unsupported`，不会静默降级（见 `docs/phase6-debts.md`）。
- **Rust**：当前实测 `rustc 1.99.1` / stable。仓库**没有**
  `rust-toolchain.toml`，MSRV 也未声明 —— 这是已记录的可重复构建债务。
- **C 工具链**：`rusqlite` 使用 `bundled-sqlcipher-vendored-openssl`，
  首次构建会从源码编译 SQLCipher 4.20.0 / SQLite 3.54.1 与 OpenSSL 3.6.3。
  需要 C 编译器与 `make`；OpenSSL 构建脚本还需要 `perl`。
  macOS 上用 `xcode-select --install` 安装 Command Line Tools。
- **首次构建时间**：约 10 分钟量级（vendored OpenSSL），之后增量构建为秒级。
- **依赖锁定**：提交 `Cargo.lock`；不要用系统 SQLCipher/OpenSSL 替代
  vendored 组合（`Cargo.toml` 解释了可重复构建的理由）。

## 2. 构建

```bash
# 调试
cargo build --bin sev
# 产物：target/debug/sev

# 发布
cargo build --release --bin sev
# 产物：target/release/sev

# 直接运行
cargo run --bin sev -- -help   # 退出 0
```

发布产物静态链接 vendored OpenSSL。可用以下命令确认没有动态
`libssl`/`libcrypto`：

```bash
otool -L target/release/sev | grep -iE 'ssl|crypto' || echo "static/vendored"
```

## 3. 安装与分发

```bash
# 安装到 ~/.cargo/bin/sev
cargo install --path . --bin sev

# 或安装到指定前缀
cargo install --path . --bin sev --root /tmp/sev-install
```

- 包在 `Cargo.toml` 中标记 `publish = false`；发布到 crates.io 不适用，
  不要执行 `cargo publish`。
- CI 与远端**已有**（2026-12-24）：`.github/workflows/ci.yml` 加
  `github.com/bewlief/sqlite-envelope-vault`。但**签名、公证与安装器仍然没有**，
  发布到其他机器仍需手工复制 `target/release/sev`（或 `cargo install --path .`）
  并在目标平台重新验证。

## 4. 发布前检查

```bash
# 依赖许可证/来源/公告（策略在 deny.toml）
cargo deny check

# 已知漏洞扫描：联网更新 advisory-db；离线时用 --no-fetch（需本地已有 DB）
cargo audit
cargo audit --no-fetch

# 全档测试（fmt + clippy×2 + doc + test×2 + demo + sev -help）
bash scripts/check.sh --full
```

运行时加密验证在 `tests/sqlcipher_integration.rs`：`PRAGMA cipher_version`
下限、stock sqlite 打不开、Raw Key 语义、明文 canary。不要只凭
`Cargo.toml` 的 feature 名判断 SQLCipher 已生效 —— 本仓库曾出现过
`bundled` 未启用 SQLCipher 的事故（见 `Cargo.toml` 注释）。

## 5. 已知限制

- CI 只跑 `ubuntu-latest`：macOS runner 分配不到（两次 run 排队 15 分钟后被
  取消，详见 workflow 内注释），所以 **macOS 门禁目前仍只有本地手工证据**。
- Linux 的**测试套件**已在 CI 验证（275/275，run 51488857962）。但这不等于
  「Linux 的同步语义验证过了」：`F_FULLFSYNC` 路径是 macOS-only、在 Linux 上
  根本不参与编译，崩溃一致性与故障注入也仍未做。详见
  [TESTING.md](TESTING.md) 的「已知测试缺口」。
- MSRV 未声明：依赖侧硬下限是 1.89.0（`rusqlite` 的 `rust-version`），
  但本 crate 未在旧工具链上实测过，理由见 `Cargo.toml` 注释。
  包级 `license` **已**声明为 MIT。
- 非 Unix 平台显式 `Unsupported`；Windows 原语未实现，且开发机无 Windows
  target 可验。
- 阶段 5（备份/恢复）与阶段 6（分平台故障注入）未完成，见
  [phase6-debts.md](phase6-debts.md)。
