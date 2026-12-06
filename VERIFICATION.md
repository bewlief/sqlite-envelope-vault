# 验证报告：信封加密 SQLite 模块

生成日期 2026-12-06。本报告只记录**实际执行过**的检查与其真实结果。

## 一、资料权威层级

`design.md` 不是事实来源。已确认缺陷：物理页大小 4124（应为 4136）、
"100% 纯 Rust 无 C 依赖"（与 `rusqlite` 的 `bundled` 矛盾）、未闭合的 toml
代码围栏、物理布局块与白皮书导言各重复两次、结构清单遗漏 `bip39_chinese_words.rs`。
其中前四项已修正，结构清单已补。

层级：RFC / BIP / SQLite 官方规范 > 磁盘字节布局（一致性测试固化）> design.md > 代码注释。

## 二、一手资料与溯源锚定

| 资料 | 钉住的版本 | 核验结果 |
|---|---|---|
| `bip-0039/english.txt` | commit `ce1862ac6bcffa1dd20aad858380e51e66e949ea` | 与仓库词表**一致** |
| `bip-0039/chinese_simplified.txt` | commit `7d77befd2b14359b9386fc1f9fb15f82d418fb34` | 与仓库词表**一致** |
| BIP-39 测试向量 | trezor/python-mnemonic `vectors.json` | 见下 |

重新获取命令：

```bash
curl -sS -o english.txt \
  https://raw.githubusercontent.com/bitcoin/bips/ce1862ac6bcffa1dd20aad858380e51e66e949ea/bip-0039/english.txt
curl -sS -o chinese_simplified.txt \
  https://raw.githubusercontent.com/bitcoin/bips/7d77befd2b14359b9386fc1f9fb15f82d418fb34/bip-0039/chinese_simplified.txt
shasum -a 256 english.txt chinese_simplified.txt
```

**溯源过程本身发现了一次错误**：最初把 `english.txt` 的 commit 同时套用到两个词表上，
校验时发现 `chinese_simplified.txt` 在该 commit 下不存在（取回的是 404 页面）。
两个文件的历史不同，必须分别钉版本。这正是溯源纪律的价值。

## 三、外部真值验证（已执行）

### BIP-39 官方向量 —— 通过

`recovery::tests::matches_official_bip39_vectors` 用官方 256-bit 向量做双向锚定：

- 熵 `0000…0000` → 必须产出 23 个 `abandon` + `art`
- 熵 `7f7f…7f7f` → 必须产出 `legal winner thank year … title`

正向（熵→助记词）与反向（助记词→校验）都通过。

**这条测试的意义**：自洽测试无法发现"算法整体写错但内部一致"的情况。
与官方向量逐词一致，才证明编码真正符合 BIP-39。

### SHA-256 NIST 向量 —— 通过

`recovery::tests::sha256_matches_nist_vectors` 校验空串与 `"abc"` 的标准摘要。

## 四、安全扫描（已执行）

### `cargo audit` —— 发现 1 个漏洞

```
Crate:     libsqlite3-sys
Version:   0.28.0
Title:     libsqlite3-sys via C SQLite CVE-2026-119375
ID:        RUSTSEC-2026-0459
Severity:  6.8 (medium)
Solution:  Upgrade to >=0.39.0 (patched)
```

这是 `rusqlite` 的 `bundled` 特性编译进产物的 **C 版 SQLite**。
当前 pin 的 `rusqlite 0.31` 拉取 `libsqlite3-sys 0.28.0`，需升级到
`rusqlite >= 0.39` 才能获得已修复版本。

**状态：未修复。** 升级主依赖属于需授权的变更，且 `rusqlite` 0.31→0.43 有
breaking change，需单独排期。

### `unsafe` 审计 —— 第一方代码为 0

`grep -rn 'unsafe' src/` 无匹配。注意这只覆盖本 crate，**不含依赖**。
`cargo-geiger` 未安装，故未做含依赖的完整审计。

## 五、质量门禁（已执行）

```
cargo fmt --check                             clean
cargo clippy --all-targets -- -D warnings     0 errors
cargo test                                    63 lib + 13 集成，全部通过
cargo run --bin sqlite-envelope-vault         8 步端到端演示通过
```

## 六、未能执行的检查（明确标注原因）

| 检查 | 状态 | 原因 |
|---|---|---|
| `cargo miri test` | **未执行** | stable 工具链在 `aarch64-apple-darwin` 上无 miri 组件，`rustup component add miri` 报不可用。需 nightly。**VFS 的偏移运算因此未经 UB 检测** |
| `cargo geiger` | 未执行 | 未安装。仅以 grep 确认第一方无 `unsafe` |
| `cargo deny` | 未执行 | 未安装。许可证与重复依赖未审 |
| `proptest` 属性测试 | 未执行 | 需新增依赖，属未授权变更 |
| `cargo fuzz` VFS 读路径 | 未执行 | 需 nightly + 新增依赖 |
| Python 独立重实现交叉核对 | 未执行 | 环境无 `argon2` / `cryptography` / `pycryptodome`，且 XChaCha20 需自行实现 HChaCha20 |
| Argon2id RFC 9106 官方向量 | 未执行 | 未接入 |
| XChaCha20-Poly1305 官方向量 | 未执行 | 未接入 |
| `--features keychain` | **失败** | 见下 |

## 七、已知问题与不确定性

### 1. `keychain` 特性不可用

`--features keychain` 下 1 条测试失败。根因：解析出的 `keyring` 无
`security-framework` 依赖，`apple-native` 未启用，特性静默退回到 keyring
内置存储而非 macOS Keychain，且该存储下 `get_or_create_key` 不幂等。
默认特性不受影响。

### 2. 无跨进程锁

两个进程同时改密会交错写块。旧的 rename 方案同样如此，性质未变。

### 3. 未经外部密码学审计

**底层原语（RustCrypto 的 chacha20poly1305 / argon2）有公开审计，
但"4KB 头部 + 三槽位 + 逐页 AEAD"这个上层信封方案没有。**
测试通过不等于安全，这两件事不应混淆。

### 4. 威胁模型未在 design.md 中定义

设计未说明对手是谁、能做什么。这影响多项判断：
DEK 存放在按规范化路径索引的进程全局 `KeyStore` 中，
在"本机恶意进程"模型下是脆弱的，而 design.md 从未讨论此模型。
以下决策由实现者补上、**待作者确认**：

- 非 mac/win 平台 `PlatformKeychainProvider` 退化为 `MockHardwareProvider`
- 认证失败不区分"口令错误"与"数据损坏"（避免成为口令猜测预言机）
- 断电原子性采用双代 A/B 头部方案
- `Vault::forget(path)` 必须手动调用（`rusqlite::Connection` 无关闭钩子）

### 5. design.md 未提及 mnemonic→seed 步骤

BIP-39 完整流程包含 `PBKDF2-HMAC-SHA512(mnemonic, "mnemonic"+salt, 2048)`
得到 seed。本模块直接用助记词派生 KEK，**跳过了标准 seed 派生**。
这意味着恢复码与比特币钱包**不互通**——只在语义上兼容词表，不在协议上兼容。
若目标是"救灾码可在其他钱包中恢复"，当前实现不满足。