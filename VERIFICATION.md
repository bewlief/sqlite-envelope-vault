# 验证报告：信封加密 SQLite 模块

> **历史文档（2026-12-06）**：本报告针对旧的自定义 VFS / 信封 v5 架构。
> HEAD 已改用 SQLCipher + 独立 `vault.keys`；当前验证基线是
> `scripts/check.sh --full` 与 `docs/specs/vault-keys-format-v1.md`。
> 本报告保留作历史证据，不再描述 HEAD 的实现。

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

**门禁的定义在 `scripts/check.sh`，不在本文档。** 本节只是某次运行的记录。

```
bash scripts/check.sh          # 快档：fmt + clippy×2 + doc，实测约 1 秒
bash scripts/check.sh --full   # 全档：加 test×2 + 两个 bin 冒烟，2-4 分钟
bash scripts/check.sh --list   # 只看各档包含哪些检查，不执行
```

**为什么改成这样**：此前本节与 HANDOFF 开头**各自复述**一遍命令清单，
而没有任何东西执行它。两个后果都已经发生：

1. `cargo doc` 不在那两份清单里，于是两处 rustdoc 断链一直留着没人发现
   （见下）；
2. 手维护的数字反复腐烂 —— 本节此前记的是「63 lib + 13 集成」，
   而当时实际已是 137。

现在命令与结果都由脚本产出。文档只记**日期与那一次的输出**，不再充当权威清单。

### 2026-12-11 全档运行记录

`bash scripts/check.sh --full` 的**原样输出**（不手工排版，脚本打什么就记什么）：

```
[INFO] 全档门禁（仓库根：/Users/xjming/xcodes/rustc/sqlite-envelope-vault）
PASS  cargo fmt --check
PASS  cargo clippy （默认配置） -D warnings
PASS  cargo clippy （--all-features） -D warnings
PASS  cargo doc --no-deps（0 warning）
PASS  cargo test （默认配置）（137 passed / 0 failed）
PASS  cargo test （--all-features）（137 passed / 0 failed）
PASS  cargo run --example demo（端到端演示）
PASS  cargo run --bin sev -- -help（契约要求退出 0）

门禁通过。
```

> 这一行记录是在把演示程序从 `[[bin]]` 移到 `examples/demo.rs` **之后**跑的。
> 移动之前它是 `cargo run --bin sqlite-envelope-vault`，且占着包名 —— 
> 见 `examples/demo.rs` 的模块文档与 `Cargo.toml` 的注释。
>
> 同一次移动还带来一个可观察的改善：`cargo run` 不带参数**不再报错**。
> 移动前有两个 `[[bin]]` 且未设 `default-run`，实测报
> `could not determine which binary to run`；现在 `sev` 是唯一 bin，
> `cargo run` 直接运行它。

> 这份分解（69 lib + 4 头部伪造探针 + 3 属性测试 + 8 security_probe
> + 6 sev CLI 基线 + 18 sev CLI 契约 + 16 sev CLI 输出 + 13 vault_tests）
> **已从本节删除**：脚本只输出每个配置的总数，按文件分解是 `ls tests/`
> 加跑一次 `cargo test` 就能看到的便宜查询，把它抄进散文里只会腐烂。
> 上面那行数字属于**这一天的记录**，不代表当前值。
>
> `--all-features` 在 2026-12-11 之前**既红又没人跑**：5 处 clippy 错误
> + 1 条测试失败，两者都已修，见第七节。

### 为什么 `cargo doc` 也在门禁里

2026-12-11 加入。**它不是可省略的冗余项，删掉会让一类问题重新积累。**

加它的原因是当场发现了两处 `rustdoc::broken_intra_doc_links`，而它们
**此前一直存在、一直没人发现** —— 因为门禁里从来没有这一项。两处都已修：

| 位置 | 成因 | 修法 |
|---|---|---|
| `src/envelope.rs` `validate_block` 文档 | 写了 `Self::resolve_block`，但 `validate_block` 是 `impl Envelope` **之外**的自由函数，文档注释里没有 `Self` 可绑定。**不是私有性问题** —— `resolve_block` 是 `pub` | 改用全路径 `Envelope::resolve_block` |
| `src/hardware/mod.rs` 平台支持表 | `WinKeychainProvider` 位于 `#[cfg(target_os = "windows")]` 之后，非 Windows 平台生成文档时该类型不存在 | 降级为纯代码文本，并注明**不要修回链接** |

第二处是 **cfg 伪影**：rustdoc 看不见 `#[cfg]` 的另一侧。同一类伪影此前也
制造过 clippy 的假死代码报告（clippy 同样看不见 cfg 的另一侧），那边的正解是
cfg 门控字段而非 `#[allow]` 抑制 —— 这里同理，**不要**用 `#[allow]` 压掉警告。

`cargo doc` 很便宜（增量构建秒级），而它能挡住的是「文档链接静默腐烂」这类
只有真正生成文档时才暴露的问题。

**`clippy -D warnings` 不覆盖它，这一点有本轮的对照证据，不是推断**：在修掉
上面两处断链**之前**的那棵树上，同一时刻跑出

```
cargo clippy --all-targets -- -D warnings               0 errors
cargo clippy --all-targets --all-features -D warnings   0 errors
cargo doc --no-deps                                      2 warnings
```

clippy 全绿而 `cargo doc` 报 2 条 —— 同一棵树，同时刻。原因是
`broken_intra_doc_links` 属 **rustdoc lint**，不在 clippy 的检查范围内，
所以 `-D warnings` 对它无效。这也解释了这两处断链为什么能一直留着：
门禁里的每一项都是绿的，没有任何一项会去看文档链接。

## 六、未能执行的检查（明确标注原因）

| 检查 | 状态 | 原因 |
|---|---|---|
| `cargo miri test` | **未执行** | stable 工具链在 `aarch64-apple-darwin` 上无 miri 组件，`rustup component add miri` 报不可用。需 nightly。**VFS 的偏移运算因此未经 UB 检测** |
| `cargo geiger` | 未执行 | 未安装。仅以 grep 确认第一方无 `unsafe` |
| `cargo deny` | 未执行 | 未安装。许可证与重复依赖未审 |
| `proptest` 属性测试 | ~~未执行~~ | **已执行**，见第五节的 3 条。此前记「需新增依赖，属未授权变更」已陈旧：`proptest` 早就是 dev-dependency，`tests/property_boundary.rs` 一直在跑 |
| `cargo fuzz` VFS 读路径 | 未执行 | 需 nightly + 新增依赖 |
| Python 独立重实现交叉核对 | 未执行 | 环境无 `argon2` / `cryptography` / `pycryptodome`，且 XChaCha20 需自行实现 HChaCha20 |
| Argon2id RFC 9106 官方向量 | 未执行 | 未接入 |
| XChaCha20-Poly1305 官方向量 | 未执行 | 未接入 |
| `--features keychain` | ~~失败~~ | **已通过**（137/0），见第七节第 1 条 |

## 七、已知问题与不确定性

### 1. ~~`keychain` 特性不可用~~ —— 已修（2026-12-11）

原记录：`--features keychain` 下 1 条测试失败，根因是 `keyring` 的
`apple-native` 未启用，特性静默退回到内置 mock 存储而非 macOS Keychain。

**已修，现在 `cargo test --all-features` 是 137/0。**

根因查实到源码行：`keyring-3.6.3/src/lib.rs:279-280` 写着

```rust
#[cfg(all(target_os = "macos", not(feature = "apple-native")))]
pub use mock as default;
```

而 mock 把秘密存在**实例字段**里（`mock.rs:50-51` 的 `inner: Mutex<RefCell<MockData>>`），
本工具的 `native_get` / `native_set` 却**每次调用都新建** `keyring::Entry` ——
set 写进的那个实例当场被丢弃，下一次 get 面对全新空 mock 返回 `NoEntry`，
于是 `get_or_create_key` 每次都生成新随机密钥，`get_or_create_is_idempotent` 必然失败。

**修法**：`Cargo.toml` 增加一张 target 表，只在 macOS 上给 `keyring` 启用
`apple-native`。与 keyring 自己按 target 声明 `security-framework` 的做法一致
（macos 用 v3、ios 用 v2），所以不会在 Linux 上拉一个编不过来的 crate。

**授权与副作用**：验证需要向登录钥匙串写入真实条目并可能弹出系统授权框 ——
那是修改仓库之外的系统，**经用户明确授权后才跑**。该测试已加 `delete_key`
清理，所以不会在钥匙串里累积条目。

详细记录见 [HANDOFF.md](HANDOFF.md) 缺口 1。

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